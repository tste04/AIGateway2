// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Decision
//
// A decision carries the payload and stays in process. The audit log gets the
// derived, payload-free `AuditEvent`.

/// What happens to the request.
public enum Disposition: String, Sendable, Codable {
    case allow
    /// Forward with modified content (sanitized or masked).
    case allowModified
    case block
}

/// Run time of one pipeline stage, the basis for latency budgets and metrics.
public struct StageTiming: Sendable, Codable, Equatable {
    public let stage: String
    public let milliseconds: Double
    /// The stage exceeded its time budget. Assessed after the run, which
    /// cannot be aborted (see `GatewayPipeline.budgetTiming`): the flag
    /// decides whether the result still counts, not whether the stage ran.
    public let timedOut: Bool

    public init(stage: String, milliseconds: Double, timedOut: Bool = false) {
        self.stage = stage
        self.milliseconds = milliseconds
        self.timedOut = timedOut
    }
}

/// The gateway's result for one request.
public struct GatewayDecision: Sendable, Codable, Equatable {
    /// Links request, decision, audit event and response.
    public let correlationID: String
    public let disposition: Disposition
    public let riskScore: Double
    public let findings: [Finding]
    /// The content to continue with (sanitized or masked). For `.block`, the
    /// original content for quarantine, or empty if the request was rejected
    /// before scanning.
    public let content: String
    public let timings: [StageTiming]
    /// Set when a stage exceeded its time budget, so the decision follows
    /// `FailureMode` instead of a complete assessment.
    public let degraded: Bool

    public init(
        correlationID: String,
        disposition: Disposition,
        riskScore: Double,
        findings: [Finding],
        content: String,
        timings: [StageTiming] = [],
        degraded: Bool = false
    ) {
        self.correlationID = correlationID
        self.disposition = disposition
        self.riskScore = riskScore
        self.findings = findings
        self.content = content
        self.timings = timings
        self.degraded = degraded
    }

    public var totalMilliseconds: Double {
        timings.reduce(0) { $0 + $1.milliseconds }
    }

    /// Highest severity among the findings, `nil` if there are none.
    public var maxSeverity: Severity? {
        findings.map(\.severity).max()
    }
}
