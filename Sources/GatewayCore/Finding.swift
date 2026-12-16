// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Finding
//
// A finding carries no excerpt of the content: findings feed the audit log,
// and raw text there is the leak the firewall exists to prevent.

/// A single hit of a detection rule.
public struct Finding: Sendable, Codable, Equatable {
    /// Stable rule ID that suppressions and SIEM rules bind to.
    public let ruleID: RuleID
    public let category: FindingCategory
    public let severity: Severity
    /// Contribution to the risk score (0...1, additive).
    public let weight: Double
    /// Display text. May be reworded; never parse it.
    public let message: String
    /// Number of matches in the content.
    public let occurrences: Int

    public init(
        ruleID: RuleID,
        category: FindingCategory,
        severity: Severity,
        weight: Double,
        message: String,
        occurrences: Int = 1
    ) {
        self.ruleID = ruleID
        self.category = category
        self.severity = severity
        self.weight = weight
        self.message = message
        self.occurrences = occurrences
    }
}

/// Result of one scanner run.
///
/// A scanner detects and sanitizes. Whether a result blocks is decided by
/// `GatewayPolicy` alone, so thresholds can change without touching a scanner.
public struct ScanResult: Sendable, Codable, Equatable {
    public let findings: [Finding]
    /// The content to continue with, possibly sanitized or masked.
    public let content: String
    /// Sum of the rule weights before provenance weighting, kept so the
    /// policy can subtract suppressed rules exactly.
    public let rawScore: Double
    /// The applied provenance multiplier (`SourceTrust.riskMultiplier`).
    public let trustMultiplier: Double
    /// Whether `content` differs from the input.
    public let wasModified: Bool

    /// Normalized risk in 0...1, the value thresholds apply to.
    public var riskScore: Double { min(1.0, rawScore * trustMultiplier) }

    public init(
        findings: [Finding],
        content: String,
        rawScore: Double,
        trustMultiplier: Double,
        wasModified: Bool
    ) {
        self.findings = findings
        self.content = content
        self.rawScore = rawScore
        self.trustMultiplier = trustMultiplier
        self.wasModified = wasModified
    }

    /// A result with no findings and unchanged content.
    public static func clean(_ content: String) -> ScanResult {
        ScanResult(findings: [], content: content, rawScore: 0, trustMultiplier: 1, wasModified: false)
    }
}

/// Interface for the text-based firewall stages (injection, PII, DLP).
/// Malware scanning works on bytes and uses `PayloadScanner`.
public protocol ContentScanner: Sendable {
    /// Stable stage name, reported in `StageTiming`.
    var stageName: String { get }

    /// `async` so that stages which must await (vault actor, scanner socket)
    /// can conform. A synchronous scanner satisfies the requirement as is.
    func scan(_ content: String, trust: SourceTrust) async -> ScanResult
}

/// Interface for stages that work on bytes (malware scanning).
///
/// Decoding an attachment to a `String` would mean parsing it before it is
/// checked, so this stage runs before anything parses content. It returns a
/// `ScanResult` so that `GatewayPolicy` has a single decision path. `content`
/// stays empty and `wasModified` false: a byte scanner can only pass an
/// attachment or fail the request.
public protocol PayloadScanner: Sendable {
    var stageName: String { get }

    /// - Parameters:
    ///   - name: File name, if known. Attacker-controlled, so only a hint.
    ///   - mediaType: The claimed type, also attacker-controlled. Useful only
    ///     for checking against the actual content.
    func scan(_ bytes: Data, name: String?, mediaType: String?) async -> ScanResult
}
