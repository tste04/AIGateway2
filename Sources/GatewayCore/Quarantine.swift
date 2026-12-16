// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Quarantine for the feedback loop
//
// Tuning rules needs example text, and an `AuditEvent` never contains payload,
// so the feedback loop cannot be fed from the audit log. Quarantine is the
// separate path for it, with its own switch, detail level and retention, and
// it is off by default. What it stores is time-limited evidence, not a log.

/// How much of a sample is retained.
public enum QuarantineDetail: String, Sendable, Codable, CaseIterable, Comparable {
    /// Rule IDs, categories and numbers only, no text. The safe default.
    case counts
    /// PII-masked text, the level for regular use. Injection patterns are
    /// structural ("ignore all previous instructions", homoglyphs, letter
    /// spacing) and survive masking, so the injection rules can be tuned on
    /// masked text.
    case masked
    /// Raw text. An explicit operator decision, in practice only needed to
    /// tune the PII rules themselves.
    case raw

    private var rank: Int {
        switch self {
        case .counts: return 0
        case .masked: return 1
        case .raw: return 2
        }
    }

    public static func < (lhs: QuarantineDetail, rhs: QuarantineDetail) -> Bool {
        lhs.rank < rhs.rank
    }
}

public struct QuarantinePolicy: Sendable, Equatable {
    public var enabled: Bool
    /// Highest detail level that may be stored. `QuarantineSample.detail`
    /// holds the level actually stored, which is lower when this one could
    /// not be produced.
    public var detail: QuarantineDetail
    /// Retention period in seconds. Without one the quarantine would be an
    /// archive of prompts, which the audit invariant is meant to prevent.
    public var retention: TimeInterval
    /// Width of the band below the block threshold that is also collected;
    /// 0 disables it. The most useful samples sit just below the threshold:
    /// false positives and attacks that narrowly passed.
    public var nearMissBand: Double

    public init(enabled: Bool = false,
                detail: QuarantineDetail = .counts,
                retention: TimeInterval = 7 * 24 * 3600,
                nearMissBand: Double = 0.15) {
        self.enabled = enabled
        self.detail = detail
        self.retention = retention
        self.nearMissBand = nearMissBand
    }

    public static let standard = QuarantinePolicy()
    /// Enabled at the `masked` detail level.
    public static let masked = QuarantinePolicy(enabled: true, detail: .masked)

    /// Whether a decision is collected: blocks always, otherwise everything
    /// inside the near-miss band. There is no random sampling, which would
    /// make samples irreproducible and add nondeterminism to a security
    /// component.
    public func collects(disposition: Disposition,
                         riskScore: Double,
                         blockThreshold: Double) -> Bool {
        guard enabled else { return false }
        if disposition == .block { return true }
        guard nearMissBand > 0 else { return false }
        return riskScore >= blockThreshold - nearMissBand
    }
}

public struct QuarantineSample: Sendable, Codable, Equatable {
    public let correlationID: String
    public let timestamp: Date
    public let subject: String
    public let tenant: String?
    public let model: String?

    public let disposition: Disposition
    public let riskScore: Double
    public let ruleIDs: [RuleID]
    public let categories: [FindingCategory]

    /// The level actually stored, which may be lower than the policy allows.
    public let detail: QuarantineDetail
    /// The retained text. `nil` at level `counts`.
    public let content: String?
    /// The sample must be deleted from this time on.
    public let expiresAt: Date

    public init(correlationID: String,
                timestamp: Date,
                principal: Principal,
                model: String?,
                disposition: Disposition,
                riskScore: Double,
                ruleIDs: [RuleID],
                categories: [FindingCategory],
                detail: QuarantineDetail,
                content: String?,
                expiresAt: Date) {
        self.correlationID = correlationID
        self.timestamp = timestamp
        self.subject = principal.subject
        self.tenant = principal.tenant
        self.model = model
        self.disposition = disposition
        self.riskScore = riskScore
        self.ruleIDs = ruleIDs
        self.categories = categories
        self.detail = detail
        self.content = content
        self.expiresAt = expiresAt
    }
}

/// Destination for samples. The implementation decides on storage location
/// and access protection, and it must enforce `expiresAt`.
public protocol QuarantineSink: Sendable {
    func store(_ sample: QuarantineSample) async
}

public struct Quarantine: Sendable {
    public let sink: QuarantineSink
    public let policy: QuarantinePolicy

    public init(sink: QuarantineSink, policy: QuarantinePolicy = .masked) {
        self.sink = sink
        self.policy = policy
    }
}

// MARK: - Reference implementation

/// Keeps samples in memory and enforces their retention. Using a persistent
/// sink instead is an explicit decision to store payload durably.
public actor MemoryQuarantineSink: QuarantineSink {

    private var stored: [QuarantineSample] = []
    private let maxSamples: Int

    public init(maxSamples: Int = 1000) {
        self.maxSamples = maxSamples
    }

    public func store(_ sample: QuarantineSample) async {
        sweep(now: sample.timestamp)
        stored.append(sample)
        if stored.count > maxSamples {
            stored.removeFirst(stored.count - maxSamples)
        }
    }

    /// The samples that have not expired. Expired ones are removed first, so
    /// a reader never sees a sample that should already be deleted.
    public func samples(now: Date = Date()) -> [QuarantineSample] {
        sweep(now: now)
        return stored
    }

    public func removeAll() { stored.removeAll() }

    private func sweep(now: Date) {
        stored.removeAll { $0.expiresAt <= now }
    }
}
