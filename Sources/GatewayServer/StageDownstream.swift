// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Target: the next stage
//
// Stage mode. Unlike a provider, the next stage receives the request plus the
// firewall verdict, so it does not repeat the assessment. The format is
// canonical and provider-neutral: `GatewayHandoff` as JSON.
//
// The `message` text of a finding is not sent: it is display text that may be
// reworded. Only the machine-readable fields go out (`rule`, `category`,
// `severity`, `weight`, `occurrences`).

/// Forwards checked requests to the next stage of the chain.
public struct StageDownstream: Downstream {

    private let url: URL
    private let headers: [String: String]
    private let client: UpstreamClient

    /// - Parameters:
    ///   - url: Endpoint of the next stage. One path serves both the single
    ///     and the streamed response; `stream` in the body selects which.
    ///   - headers: Additional headers, such as a service token. This type
    ///     defines no authentication scheme of its own.
    public init(url: URL, headers: [String: String] = [:],
                client: UpstreamClient = UpstreamClient()) {
        self.url = url
        self.headers = headers
        self.client = client
    }

    public func send(_ handoff: GatewayHandoff) async throws -> ChatResponse {
        let data = try await client.send(url: url, headers: headers,
                                         body: try Self.encode(handoff, stream: false))
        return try Self.decodeResponse(data)
    }

    @discardableResult
    public func stream(_ handoff: GatewayHandoff,
                       onDelta: @escaping @Sendable (String) -> Void) async throws -> TokenUsage? {
        let events = Self.collector()
        try await client.stream(url: url, headers: headers,
                                body: try Self.encode(handoff, stream: true)) { data in
            for text in events.consume(data) { onDelta(text) }
        }
        if let failure = events.pendingFailure() { throw failure }
        return events.reportedUsage()
    }

    /// The stage-side reader. NDJSON rather than SSE because the peer is a
    /// service, not a browser. Unreadable lines are skipped; an
    /// `{"error": ...}` is recorded, not swallowed.
    static func collector() -> StreamCollector {
        StreamCollector(framing: .newlineDelimitedJSON) { payload in
            guard let object = try? JSONSerialization.jsonObject(with: Data(payload.utf8))
                    as? [String: Any] else { return StreamCollector.Event() }
            if let message = object["error"] as? String {
                return StreamCollector.Event(failure: .upstream(status: 502, body: message))
            }
            return StreamCollector.Event(delta: object["delta"] as? String,
                                         usage: StageDownstream.usage(from: object["usage"]))
        }
    }

    // MARK: - Canonical form

    static func encode(_ handoff: GatewayHandoff, stream: Bool) throws -> Data {
        var request = handoff.request
        request.stream = stream

        var principal: [String: Any] = ["subject": handoff.principal.subject]
        if let tenant = handoff.principal.tenant { principal["tenant"] = tenant }
        if !handoff.principal.scopes.isEmpty {
            // Sorted so the same caller always produces the same line.
            principal["scopes"] = handoff.principal.scopes.sorted()
        }

        let findings: [[String: Any]] = handoff.findings.map { finding in
            [
                "rule": finding.ruleID.rawValue,
                "category": finding.category.rawValue,
                "severity": finding.severity.rawValue,
                "weight": finding.weight,
                "occurrences": finding.occurrences,
            ]
        }
        let verdict: [String: Any] = [
            "disposition": handoff.disposition.rawValue,
            "risk_score": handoff.riskScore,
            "findings": findings,
        ]

        // Masked and sanitized: the only version the next stage gets to see.
        var payload: [String: Any] = [
            "model": request.model,
            "stream": request.stream,
            "messages": request.messages.map {
                ["role": $0.role.rawValue, "content": $0.content]
            },
        ]
        if let temperature = request.temperature { payload["temperature"] = temperature }
        if let maxTokens = request.maxTokens { payload["max_tokens"] = maxTokens }

        let body: [String: Any] = [
            "correlation_id": handoff.correlationID,
            "principal": principal,
            "verdict": verdict,
            "request": payload,
        ]
        return try JSONSerialization.data(withJSONObject: body, options: [.sortedKeys])
    }

    /// Reads the response of the next stage. Lenient like the provider
    /// adapters: an extra field must not make the response unreadable.
    static func decodeResponse(_ data: Data) throws -> ChatResponse {
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw GatewayServerError.malformedRequest("stage response is not a JSON object")
        }
        guard let content = object["content"] as? String else {
            throw GatewayServerError.malformedRequest("stage response has no 'content'")
        }
        return ChatResponse(model: object["model"] as? String ?? "",
                            content: content,
                            usage: usage(from: object["usage"]),
                            finishReason: object["finish_reason"] as? String)
    }

    static func usage(from value: Any?) -> TokenUsage? {
        (value as? [String: Any]).flatMap(TokenUsage.init(json:))
    }
}
