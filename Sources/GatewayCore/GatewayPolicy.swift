// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Policy
//
// Scanners detect, the policy decides: thresholds and failure behavior are
// operating parameters that change without touching a detection rule.

/// Behavior when a stage fails or exceeds its time budget.
public enum FailureMode: String, Sendable, Codable {
    /// Let the request through: availability over protection.
    case failOpen
    /// Block: protection over availability (default).
    case failClosed
}

/// Operating parameters of the gateway.
public struct GatewayPolicy: Sendable, Codable, Equatable {
    /// Risk at or above this value blocks the request.
    public var blockThreshold: Double
    public var failureMode: FailureMode
    /// Time budget per stage. A slower stage is treated as unreliable: the
    /// decision is marked `degraded` and follows `failureMode` (a block
    /// carries finding `GW-002`).
    ///
    /// The budget is assessed after the stage and does not abort it: a
    /// runaway regex cannot be interrupted from outside, and abandoning it on
    /// a side task would pile up threads under load. The bound on rule run
    /// time is `maxInputBytes`.
    public var stageBudgetMilliseconds: Double
    /// Upper bound on the input size, attachments included. Checked before
    /// any scan and blocks outright; without it the rule sets would run over
    /// arbitrarily large input.
    public var maxInputBytes: Int
    /// Upper bound on the number of messages per request. Many tiny messages
    /// would otherwise each trigger full scanner runs without reaching
    /// `maxInputBytes`.
    public var maxMessages: Int
    /// Rule IDs that do not contribute to the risk but stay visible in the
    /// audit log. The escape hatch for false positives, such as security
    /// documentation that quotes attack patterns.
    public var suppressedRules: Set<RuleID>
    /// Caps the trust of a message the client declares as `system` at
    /// `neutral`.
    ///
    /// `system` maps to `trusted`, the strongest discount (0.55), but the role
    /// label comes verbatim from the client request, so an attacker can label
    /// an injection `system` to push it below the threshold. Set this when no
    /// verified caller identity sits in front of the gateway (the default
    /// resolver is anonymous). Defaults to `false` for deployments where
    /// `system` comes from a trusted, authenticated application.
    public var capClientSystemTrust: Bool

    public init(
        blockThreshold: Double = 0.7,
        failureMode: FailureMode = .failClosed,
        stageBudgetMilliseconds: Double = 50,
        maxInputBytes: Int = 1_000_000,
        maxMessages: Int = 1_000,
        suppressedRules: Set<RuleID> = [],
        capClientSystemTrust: Bool = false
    ) {
        self.blockThreshold = blockThreshold
        self.failureMode = failureMode
        self.stageBudgetMilliseconds = stageBudgetMilliseconds
        self.maxInputBytes = maxInputBytes
        self.maxMessages = maxMessages
        self.suppressedRules = suppressedRules
        self.capClientSystemTrust = capClientSystemTrust
    }

    public static let standard = GatewayPolicy()

    /// Applies the policy to a scan result and returns the disposition and the
    /// effective risk. Suppressed rules are subtracted from the risk, but
    /// their findings are kept and stay visible in the audit log.
    public func disposition(for result: ScanResult) -> (Disposition, Double) {
        var risk = result.riskScore
        if !suppressedRules.isEmpty {
            let suppressedWeight = result.findings
                .filter { suppressedRules.contains($0.ruleID) }
                .reduce(0.0) { $0 + $1.weight }
            // Subtract from the raw sum before applying the provenance
            // multiplier; the other order gets the deduction wrong.
            risk = min(1.0, max(0, result.rawScore - suppressedWeight) * result.trustMultiplier)
        }
        if risk >= blockThreshold { return (.block, risk) }
        if result.wasModified { return (.allowModified, risk) }
        return (.allow, risk)
    }
}
