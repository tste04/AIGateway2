// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Completion event
//
// The response-path counterpart of `AuditEvent`, linked by `correlationID`.
// `AuditEvent` is emitted right after the firewall decision, so the security
// record survives a crash during the model call. What only the response path
// knows (usage, latency, outcome) is reported here. The gateway alone sees
// both request and response, so figures dropped here are lost to cost
// accounting. Like `AuditEvent`, this event carries no payload.

/// Usage, latency and outcome of a request that passed the firewall.
public struct CompletionEvent: Sendable, Codable, Equatable {
    public let correlationID: String

    // Who
    public let subject: String
    public let tenant: String?

    // What
    /// The model the provider reported, or the requested one if it reported
    /// none.
    public let model: String
    /// Usage as reported by the provider, `nil` if it reported none.
    public let usage: TokenUsage?

    // Duration and outcome
    public let upstreamMilliseconds: Double
    public let streamed: Bool
    /// HTTP status the gateway responded with.
    public let status: Int
    /// Served from the semantic cache without an upstream call. `model` and
    /// `usage` then come from the cached response, and `upstreamMilliseconds`
    /// is the time taken to serve it.
    public let cacheHit: Bool

    public init(correlationID: String,
                principal: Principal,
                model: String,
                usage: TokenUsage?,
                upstreamMilliseconds: Double,
                streamed: Bool,
                status: Int,
                cacheHit: Bool = false) {
        self.correlationID = correlationID
        self.subject = principal.subject
        self.tenant = principal.tenant
        self.model = model
        self.usage = usage
        self.upstreamMilliseconds = upstreamMilliseconds
        self.streamed = streamed
        self.status = status
        self.cacheHit = cacheHit
    }
}
