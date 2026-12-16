// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Audit event
//
// An audit event never contains payload. Audit logs are long-lived, widely
// readable and exported, so prompt text or match excerpts would make them a
// permanent store for the PII and secrets the gateway keeps out. Rule IDs,
// categories, sizes and timings are enough for forensics and SIEM correlation.

/// Payload-free audit record of a gateway decision.
public struct AuditEvent: Sendable, Codable, Equatable {
    public let eventID: String
    public let timestamp: Date
    public let correlationID: String

    // Who
    public let subject: String
    public let tenant: String?

    // What
    /// The requested model: a policy fact, not payload.
    public let model: String?
    public let disposition: Disposition
    public let riskScore: Double
    public let ruleIDs: [RuleID]
    public let categories: [FindingCategory]
    public let maxSeverity: Severity?

    // Size and duration
    public let contentBytes: Int
    public let totalMilliseconds: Double
    public let degraded: Bool

    public init(
        eventID: String,
        timestamp: Date,
        correlationID: String,
        subject: String,
        tenant: String?,
        model: String? = nil,
        disposition: Disposition,
        riskScore: Double,
        ruleIDs: [RuleID],
        categories: [FindingCategory],
        maxSeverity: Severity?,
        contentBytes: Int,
        totalMilliseconds: Double,
        degraded: Bool
    ) {
        self.eventID = eventID
        self.timestamp = timestamp
        self.correlationID = correlationID
        self.subject = subject
        self.tenant = tenant
        self.model = model
        self.disposition = disposition
        self.riskScore = riskScore
        self.ruleIDs = ruleIDs
        self.categories = categories
        self.maxSeverity = maxSeverity
        self.contentBytes = contentBytes
        self.totalMilliseconds = totalMilliseconds
        self.degraded = degraded
    }

    /// Derives the event from a decision and drops the payload. This is the
    /// only intended way to turn a `GatewayDecision` into an audit event.
    /// `eventID` and `timestamp` are injectable for deterministic tests.
    public init(
        decision: GatewayDecision,
        principal: Principal,
        model: String? = nil,
        eventID: String = UUID().uuidString,
        timestamp: Date = Date()
    ) {
        self.eventID = eventID
        self.timestamp = timestamp
        self.correlationID = decision.correlationID
        self.subject = principal.subject
        self.tenant = principal.tenant
        self.model = model
        self.disposition = decision.disposition
        self.riskScore = decision.riskScore
        self.ruleIDs = decision.findings.map(\.ruleID)
        // Deduplicate in first-seen order so the log output is stable.
        var seen = Set<FindingCategory>()
        self.categories = decision.findings.map(\.category).filter { seen.insert($0).inserted }
        self.maxSeverity = decision.maxSeverity
        self.contentBytes = decision.content.utf8.count
        self.totalMilliseconds = decision.totalMilliseconds
        self.degraded = decision.degraded
    }
}
