// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Downstream interface
//
// `ProviderDownstream` forwards to a model provider (proxy mode),
// `StageDownstream` to the next stage of the chain (stage mode). The response
// path does not see the difference.
//
// The stream delivers text deltas only. Unmasking and outgoing framing stay
// with the caller, so the masking round trip is closed in one place.

/// What the gateway hands downstream: the masked request and the firewall
/// result, never the raw text.
public struct GatewayHandoff: Sendable {
    public let correlationID: String
    public let principal: Principal
    /// Masked and sanitized: what a model is allowed to see.
    public let request: ChatRequest
    public let disposition: Disposition
    public let riskScore: Double
    public let findings: [Finding]

    public init(correlationID: String, principal: Principal, request: ChatRequest,
                disposition: Disposition, riskScore: Double, findings: [Finding]) {
        self.correlationID = correlationID
        self.principal = principal
        self.request = request
        self.disposition = disposition
        self.riskScore = riskScore
        self.findings = findings
    }
}

public protocol Downstream: Sendable {
    /// Sends the request and returns the complete response.
    func send(_ handoff: GatewayHandoff) async throws -> ChatResponse

    /// Streams the response. `onDelta` receives text deltas without the
    /// target's framing and is called from a background thread.
    /// Returns the token usage if the target reports one.
    @discardableResult
    func stream(_ handoff: GatewayHandoff,
                onDelta: @escaping @Sendable (String) -> Void) async throws -> TokenUsage?
}

// MARK: - Target: a model provider

/// Forwards directly to a provider (proxy mode).
public struct ProviderDownstream: Downstream {

    private let dialect: ProviderAdapter
    private let baseURL: URL
    private let apiKey: String?
    private let client: UpstreamClient

    public init(dialect: ProviderAdapter, baseURL: URL, apiKey: String? = nil,
                client: UpstreamClient = UpstreamClient()) {
        self.dialect = dialect
        self.baseURL = baseURL
        self.apiKey = apiKey
        self.client = client
    }

    public func send(_ handoff: GatewayHandoff) async throws -> ChatResponse {
        var request = handoff.request
        request.stream = false
        let body = try dialect.encodeRequest(request)
        let data = try await client.send(
            url: dialect.upstreamURL(base: baseURL),
            headers: dialect.authHeaders(apiKey: apiKey),
            body: body)
        return try dialect.decodeResponse(data)
    }

    @discardableResult
    public func stream(_ handoff: GatewayHandoff,
                       onDelta: @escaping @Sendable (String) -> Void) async throws -> TokenUsage? {
        var request = handoff.request
        request.stream = true

        // Bound locally to make explicit what the `@Sendable` callback reaches.
        let target = dialect
        let body = try target.encodeRequest(request)
        let events = Self.collector(for: target)

        try await client.stream(
            url: target.upstreamURL(base: baseURL),
            headers: target.authHeaders(apiKey: apiKey),
            body: body
        ) { data in
            for text in events.consume(data) { onDelta(text) }
        }
        // An in-band provider error (`{"error": ...}` with HTTP 200) is thrown
        // after the stream ends; otherwise an empty stream would look complete.
        if let failure = events.pendingFailure() { throw failure }
        return events.reportedUsage()
    }

    /// The provider-side reader. `internal` so the chunk-boundary tests run
    /// the reader used in production.
    static func collector(for dialect: ProviderAdapter) -> StreamCollector {
        StreamCollector(framing: dialect.framing) { payload in
            StreamCollector.Event(
                delta: dialect.streamDelta(fromEventPayload: payload),
                usage: dialect.streamUsage(fromEventPayload: payload),
                failure: dialect.streamFailure(fromEventPayload: payload))
        }
    }
}

/// Splits a stream into events across chunk boundaries for both downstream
/// targets; the supplied reader decides what a payload means. A locked class
/// because the callback arrives on a background thread and
/// `EventStreamParser` is a mutating value.
final class StreamCollector: @unchecked Sendable {

    /// What a reader extracts from a payload; every field is optional.
    struct Event {
        var delta: String?
        var usage: TokenUsage?
        var failure: GatewayServerError?

        init(delta: String? = nil, usage: TokenUsage? = nil,
             failure: GatewayServerError? = nil) {
            self.delta = delta
            self.usage = usage
            self.failure = failure
        }
    }

    private var parser: EventStreamParser
    private let read: (String) -> Event
    private var usage: TokenUsage?
    private var failure: GatewayServerError?
    private let lock = NSLock()

    init(framing: StreamFraming, read: @escaping (String) -> Event) {
        self.parser = EventStreamParser(framing: framing)
        self.read = read
    }

    func consume(_ data: Data) -> [String] {
        lock.lock(); defer { lock.unlock() }
        var deltas: [String] = []
        for payload in parser.consume(data) {
            let event = read(payload)
            if let reported = event.usage {
                usage = usage.map { $0.merging(reported) } ?? reported
            }
            if let raised = event.failure {
                failure = raised
            }
            if let text = event.delta, !text.isEmpty {
                deltas.append(text)
            }
        }
        return deltas
    }

    func reportedUsage() -> TokenUsage? {
        lock.lock(); defer { lock.unlock() }
        return usage
    }

    /// A failure reported inside the stream. Stored rather than thrown because
    /// the callback cannot throw; the caller checks it after the stream ends.
    func pendingFailure() -> GatewayServerError? {
        lock.lock(); defer { lock.unlock() }
        return failure
    }
}
