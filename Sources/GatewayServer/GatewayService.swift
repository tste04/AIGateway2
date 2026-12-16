// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import Dispatch
import GatewayCore
import InputFirewall

// MARK: - Service
//
// Connects server, pipeline, adapters and upstream. The client speaks one of
// three dialects. The gateway scans and masks the request, forwards it to the
// configured provider and answers in the dialect of the request.

public struct GatewayConfiguration: Sendable {
    public var port: UInt16
    /// On by default. TLS termination is left to the operator.
    public var loopbackOnly: Bool
    public var upstream: ProviderKind
    public var upstreamBaseURL: URL
    public var apiKey: String?
    public var maxBodyBytes: Int
    /// Adds rule IDs to the 403, the rejection reason to the 401 and the
    /// upstream detail to the 502. Off by default because these leak
    /// information to the caller. Operators correlate through `correlation_id`
    /// and the audit log.
    public var debugErrorDetails: Bool
    /// Operating limits of the HTTP server (see `HTTPServer`).
    public var readTimeoutSeconds: Int
    public var maxConcurrentConnections: Int
    /// Timeout of the upstream call in seconds. A `Downstream` passed to
    /// `GatewayService` brings its own client and timeout.
    public var upstreamTimeoutSeconds: TimeInterval

    public init(port: UInt16 = 8080, loopbackOnly: Bool = true,
                upstream: ProviderKind = .ollama,
                upstreamBaseURL: URL = URL(string: "http://127.0.0.1:11434")!,
                apiKey: String? = nil, maxBodyBytes: Int = 1_000_000,
                debugErrorDetails: Bool = false,
                readTimeoutSeconds: Int = 30,
                maxConcurrentConnections: Int = 64,
                upstreamTimeoutSeconds: TimeInterval = 120) {
        self.port = port
        self.loopbackOnly = loopbackOnly
        self.upstream = upstream
        self.upstreamBaseURL = upstreamBaseURL
        self.apiKey = apiKey
        self.maxBodyBytes = maxBodyBytes
        self.debugErrorDetails = debugErrorDetails
        self.readTimeoutSeconds = readTimeoutSeconds
        self.maxConcurrentConnections = maxConcurrentConnections
        self.upstreamTimeoutSeconds = upstreamTimeoutSeconds
    }
}

public final class GatewayService: @unchecked Sendable {

    private let configuration: GatewayConfiguration
    private let pipeline: GatewayPipeline
    private let downstream: Downstream
    private let principals: PrincipalResolver
    /// Runs before the pipeline, so a rejected request costs no scanning.
    private let rateGuard: RateGuard?
    private let onAudit: (@Sendable (AuditEvent) -> Void)?
    private let onCompletion: (@Sendable (CompletionEvent) -> Void)?
    private var server: HTTPServer?

    /// Proxy mode: the target is the configured provider.
    public convenience init(configuration: GatewayConfiguration,
                           pipeline: GatewayPipeline,
                           client: UpstreamClient? = nil,
                           principals: PrincipalResolver = AnonymousPrincipalResolver(),
                           rateGuard: RateGuard? = nil,
                           onAudit: (@Sendable (AuditEvent) -> Void)? = nil,
                           onCompletion: (@Sendable (CompletionEvent) -> Void)? = nil) {
        // Without an injected client, build one with the configured timeout.
        self.init(configuration: configuration,
                  pipeline: pipeline,
                  downstream: ProviderDownstream(
                    dialect: Providers.adapter(for: configuration.upstream),
                    baseURL: configuration.upstreamBaseURL,
                    apiKey: configuration.apiKey,
                    client: client ?? UpstreamClient(timeout: configuration.upstreamTimeoutSeconds)),
                  principals: principals,
                  rateGuard: rateGuard,
                  onAudit: onAudit,
                  onCompletion: onCompletion)
    }

    /// Stage mode: the target is passed in. `configuration.upstream` and
    /// `upstreamBaseURL` are unused.
    ///
    /// - Parameter principals: Resolves the caller. The default
    ///   `AnonymousPrincipalResolver` ignores identity headers. Tenant
    ///   separation and a partitioned cache require a real resolver.
    public init(configuration: GatewayConfiguration,
                pipeline: GatewayPipeline,
                downstream: Downstream,
                principals: PrincipalResolver = AnonymousPrincipalResolver(),
                rateGuard: RateGuard? = nil,
                onAudit: (@Sendable (AuditEvent) -> Void)? = nil,
                onCompletion: (@Sendable (CompletionEvent) -> Void)? = nil) {
        self.configuration = configuration
        self.pipeline = pipeline
        self.downstream = downstream
        self.principals = principals
        self.rateGuard = rateGuard
        self.onAudit = onAudit
        self.onCompletion = onCompletion
    }

    public func start() throws {
        let server = HTTPServer(port: configuration.port,
                                loopbackOnly: configuration.loopbackOnly,
                                maxBodyBytes: configuration.maxBodyBytes,
                                readTimeoutSeconds: configuration.readTimeoutSeconds,
                                maxConcurrentConnections: configuration.maxConcurrentConnections) {
            [weak self] request, connection in
            await self?.handle(request, connection)
        }
        self.server = server
        try server.start()
    }

    /// Graceful shutdown: accepts nothing new and lets in-flight requests finish.
    ///
    /// - Returns: `false` if the drain timeout expired with requests still
    ///   running, so the caller can report an unclean stop.
    @discardableResult
    public func stop(drainSeconds: TimeInterval = 0) -> Bool {
        let drained = server?.stop(drainSeconds: drainSeconds) ?? true
        server = nil
        return drained
    }

    // MARK: - Request handling

    // `internal` so that integration tests can drive the full path with a
    // recording `HTTPResponder`. Every step that responds returns early.
    func handle(_ request: HTTPRequest, _ client: any HTTPResponder) async {
        // Created here so that the responder stamps the ID on every response,
        // including the 400/404/429 sent before the firewall. For streams the
        // header is the only carrier, because stream errors are not JSON.
        let correlationID = UUID().uuidString
        let connection = CorrelatedResponder(client, correlationID: correlationID)
        if request.path.hasPrefix("/v1/session/") {
            await handleSessionReturn(request, connection)
            return
        }
        guard let (inbound, chat) = route(request, connection) else { return }
        guard let principal = resolvePrincipal(request, connection) else { return }
        guard await admitted(principal, model: chat.model,
                             correlationID: correlationID, connection) else { return }

        let outcome = await pipeline.process(chat, principal: principal,
                                             correlationID: correlationID)
        onAudit?(outcome.audit)
        guard let forward = outcome.forward else {
            return refuse(outcome, connection)
        }

        let handoff = GatewayHandoff(
            correlationID: outcome.decision.correlationID,
            principal: principal,
            request: forward,
            disposition: outcome.decision.disposition,
            riskScore: outcome.decision.riskScore,
            findings: outcome.decision.findings)

        if let cached = outcome.cached {
            serveFromCache(cached, handoff: handoff, forward: forward,
                           inbound: inbound, session: outcome.session, connection: connection)
        } else {
            await relay(handoff, forward: forward, inbound: inbound,
                        outcome: outcome, connection: connection)
        }
        // Proxy mode closes the masking round trip here. In stage mode the next
        // stage fetches the mapping later through the return endpoints
        // (`/v1/session/*`), and an explicit close or the TTL ends it.
        if !(downstream is StageDownstream) {
            await closeSession(handoff)
        }
    }

    /// Resolves route and dialect. `nil` means the request has already been
    /// answered (health check, unknown route, unreadable body).
    private func route(_ request: HTTPRequest,
                       _ connection: any HTTPResponder) -> (ProviderAdapter, ChatRequest)? {
        if request.path == "/healthz" {
            connection.respond(status: 200, json: ["status": "ok"])
            return nil
        }
        guard request.method == "POST", let inbound = Providers.adapter(forPath: request.path) else {
            connection.respond(status: 404, json: ["error": "unknown route \(request.path)"])
            return nil
        }
        do {
            return (inbound, try inbound.decodeRequest(request.body))
        } catch {
            connection.respond(status: 400, json: ["error": "\(error)"])
            return nil
        }
    }

    /// Resolves the caller. Identity claims are not trusted blindly: the
    /// resolver decides. `cachePartition` derives from tenant and scopes, so a
    /// freely chosen tenant would be an access bypass.
    private func resolvePrincipal(_ request: HTTPRequest,
                                  _ connection: any HTTPResponder) -> Principal? {
        switch principals.resolve(request) {
        case .identified(let resolved):
            return resolved
        case .anonymous:
            return .anonymous
        case .rejected(let reason):
            var payload: [String: Any] = ["error": "unauthenticated"]
            if configuration.debugErrorDetails { payload["detail"] = reason }
            connection.respond(status: 401, json: payload)
            return nil
        }
    }

    /// Applies the rate limit: after identity (before that there is no one to
    /// limit) and before the firewall stages (scanning is the cost). Rejections
    /// are audited like any other decision, so throttling shows up in the log.
    private func admitted(_ principal: Principal, model: String, correlationID: String,
                          _ connection: any HTTPResponder) async -> Bool {
        guard let rateGuard,
              case .limited(let retryAfter) = await rateGuard.admit(principal) else { return true }

        let decision = GatewayDecision(
            correlationID: correlationID, disposition: .block, riskScore: 1.0,
            findings: [RateGuard.finding(retryAfter: retryAfter)], content: "")
        onAudit?(AuditEvent(decision: decision, principal: principal, model: model))
        let body = (try? JSONSerialization.data(withJSONObject: [
            "error": "rate limit exceeded",
            "correlation_id": correlationID,
        ], options: [.sortedKeys])) ?? Data()
        // 429 rather than 403: clients retry after a 429 and give up on a 403.
        connection.respond(status: 429, contentType: "application/json",
                           body: body,
                           extraHeaders: ["Retry-After": "\(Int(retryAfter))"])
        return false
    }

    /// Sends the block response. Rule IDs are included only with
    /// `debugErrorDetails`: they would tell an attacker which rule fired.
    private func refuse(_ outcome: GatewayPipeline.Outcome, _ connection: any HTTPResponder) {
        var payload: [String: Any] = [
            "error": "blocked by input firewall",
            "correlation_id": outcome.decision.correlationID,
        ]
        if configuration.debugErrorDetails {
            payload["rules"] = outcome.decision.findings.map { $0.ruleID.rawValue }
        }
        connection.respond(status: 403, json: payload)
    }

    /// Serves a cache hit without an upstream call.
    ///
    /// The cached response is masked and gets unmasked with the session of this
    /// request, so each caller sees only their own original values. An unknown
    /// placeholder stays in place rather than being resolved wrongly.
    private func serveFromCache(_ cached: ChatResponse, handoff: GatewayHandoff,
                                forward: ChatRequest, inbound: ProviderAdapter,
                                session: MaskingSession, connection: any HTTPResponder) {
        let hitStart = DispatchTime.now().uptimeNanoseconds
        respondFromCache(cached, inbound: inbound, session: session,
                         streamed: forward.stream, model: forward.model,
                         connection: connection)
        emitCompletion(handoff, model: cached.model.isEmpty ? forward.model : cached.model,
                       usage: cached.usage, since: hitStart,
                       streamed: forward.stream, status: 200, cacheHit: true)
    }

    /// The upstream call, one-shot or streamed, with error path and cache
    /// storage. Only the upstream time is measured here; the firewall timings
    /// are in the audit event.
    private func relay(_ handoff: GatewayHandoff, forward: ChatRequest,
                       inbound: ProviderAdapter, outcome: GatewayPipeline.Outcome,
                       connection: any HTTPResponder) async {
        let upstreamStart = DispatchTime.now().uptimeNanoseconds
        do {
            let facts: RelayFacts
            if forward.stream {
                facts = try await relayStream(handoff, inbound: inbound,
                                              session: outcome.session, connection: connection)
            } else {
                facts = try await relayOnce(handoff, inbound: inbound,
                                            session: outcome.session, connection: connection)
            }
            // Cache the masked form the provider delivered, not what the client
            // saw.
            if let ticket = outcome.cacheTicket {
                await pipeline.store(ticket, maskedResponse: ChatResponse(
                    model: facts.model, content: facts.maskedContent, usage: facts.usage))
            }
            emitCompletion(handoff, model: facts.model, usage: facts.usage,
                           since: upstreamStart, streamed: forward.stream, status: 200)
        } catch {
            if forward.stream {
                // The stream has started, so a 502 is no longer possible. Send an
                // error event in the client's dialect and end without a
                // terminator, which would signal regular completion.
                connection.writeChunk(Self.frame(
                    inbound.encodeStreamError("upstream failure"), as: inbound.framing))
                connection.endStream()
            } else {
                var payload: [String: Any] = [
                    "error": "upstream failure",
                    "correlation_id": handoff.correlationID,
                ]
                // The upstream detail can contain the provider's error body.
                if configuration.debugErrorDetails { payload["detail"] = "\(error)" }
                connection.respond(status: 502, json: payload)
            }
            // Failures are reported too: they cost time and possibly tokens.
            emitCompletion(handoff, model: forward.model, usage: nil,
                           since: upstreamStart, streamed: forward.stream, status: 502)
        }
    }

    private func closeSession(_ handoff: GatewayHandoff) async {
        await pipeline.closeSession(correlationID: handoff.correlationID,
                                    partition: handoff.principal.cachePartition)
    }

    // MARK: - Return endpoints (/v1/session/*)
    //
    // The next stage (output guardrails, approval) hands back the finished text
    // and receives the original values. Access uses the same `PrincipalResolver`
    // as the request path and is bound to the partition, so knowing a
    // correlation ID is not enough. If the mapping is missing, the text comes
    // back with placeholders and `restored` is false. Nothing is resolved from
    // the global vault.
    private func handleSessionReturn(_ request: HTTPRequest,
                                     _ connection: any HTTPResponder) async {
        guard request.method == "POST" else {
            connection.respond(status: 404, json: ["error": "unknown route \(request.path)"])
            return
        }
        guard let principal = resolvePrincipal(request, connection) else { return }
        guard let body = (try? JSONSerialization.jsonObject(with: request.body))
                as? [String: Any],
              let correlationID = body["correlation_id"] as? String,
              !correlationID.isEmpty else {
            connection.respond(status: 400, json: ["error": "correlation_id is required"])
            return
        }
        let partition = principal.cachePartition

        switch request.path {
        case "/v1/session/unmask":
            guard let content = body["content"] as? String else {
                connection.respond(status: 400, json: ["error": "content is required"])
                return
            }
            let session = await pipeline.session(correlationID: correlationID,
                                                 partition: partition)
            let text = (session ?? .empty).unmask(content)
            // Unmasking is the last step: close the mapping unless the caller
            // keeps it (for example for a preview before approval).
            if session != nil, (body["keep"] as? Bool) != true {
                await pipeline.closeSession(correlationID: correlationID,
                                            partition: partition)
            }
            connection.respond(status: 200, json: [
                "content": text,
                "restored": session != nil,
            ])
        case "/v1/session/extend":
            // Human approval outlasts the short TTL, so switch to the long one.
            let extended = await pipeline.extendSession(correlationID: correlationID,
                                                        partition: partition)
            connection.respond(status: extended ? 200 : 404, json: [
                "extended": extended,
            ])
        case "/v1/session/close":
            // The mapping is cleartext PII: drop it now rather than at the TTL.
            await pipeline.closeSession(correlationID: correlationID,
                                        partition: partition)
            connection.respond(status: 200, json: ["closed": true])
        default:
            connection.respond(status: 404, json: ["error": "unknown route \(request.path)"])
        }
    }

    /// Result of a completed upstream call.
    private struct RelayFacts {
        let model: String
        let usage: TokenUsage?
        /// The provider's response text, still with placeholders, as cached.
        let maskedContent: String
    }

    private func respondFromCache(_ cached: ChatResponse, inbound: ProviderAdapter,
                                  session: MaskingSession, streamed: Bool, model: String,
                                  connection: any HTTPResponder) {
        let text = session.unmask(cached.content)
        guard streamed else {
            var response = cached
            response.content = text
            guard let body = try? inbound.encodeResponse(response) else {
                return connection.respond(status: 500, json: ["error": "encoding failed"])
            }
            return connection.respond(status: 200, contentType: "application/json",
                                      body: body, extraHeaders: [:])
        }
        // Emulate the stream: one event with the full text, then the terminator.
        connection.beginStream(contentType: inbound.framing == .serverSentEvents
                               ? "text/event-stream" : "application/x-ndjson")
        if !text.isEmpty {
            connection.writeChunk(Self.frame(inbound.encodeStreamDelta(text, model: model),
                                             as: inbound.framing))
        }
        if let terminator = inbound.streamTerminator(model: model) {
            connection.writeChunk(Self.frame(terminator, as: inbound.framing))
        }
        connection.endStream()
    }

    private func relayOnce(_ handoff: GatewayHandoff, inbound: ProviderAdapter,
                           session: MaskingSession,
                           connection: any HTTPResponder) async throws -> RelayFacts {
        let upstream = try await downstream.send(handoff)
        var response = upstream
        // Restore the original values. `upstream` keeps the masked form for the
        // cache.
        response.content = session.unmask(upstream.content)
        connection.respond(status: 200, contentType: "application/json",
                           body: try inbound.encodeResponse(response), extraHeaders: [:])
        // Fall back to the requested model if the provider reports none.
        return RelayFacts(model: response.model.isEmpty ? handoff.request.model : response.model,
                          usage: response.usage,
                          maskedContent: upstream.content)
    }

    private func relayStream(_ handoff: GatewayHandoff, inbound: ProviderAdapter,
                             session: MaskingSession,
                             connection: any HTTPResponder) async throws -> RelayFacts {
        let model = handoff.request.model

        connection.beginStream(contentType: inbound.framing == .serverSentEvents
                               ? "text/event-stream" : "application/x-ndjson")

        // Unmasking buffers across chunk boundaries. The callback runs on a
        // background thread, hence the locked state.
        let state = RewriteState(session: session)

        let usage = try await downstream.stream(handoff) { delta in
            let text = state.push(delta)
            guard !text.isEmpty else { return }
            connection.writeChunk(Self.frame(inbound.encodeStreamDelta(text, model: model),
                                             as: inbound.framing))
        }

        // Flush the remainder: no placeholder can still be growing.
        let tail = state.flush()
        if !tail.isEmpty {
            connection.writeChunk(Self.frame(inbound.encodeStreamDelta(tail, model: model),
                                             as: inbound.framing))
        }
        if let terminator = inbound.streamTerminator(model: model) {
            connection.writeChunk(Self.frame(terminator, as: inbound.framing))
        }
        connection.endStream()
        return RelayFacts(model: model, usage: usage, maskedContent: state.maskedText())
    }

    // MARK: - Completion reporting

    private func emitCompletion(_ handoff: GatewayHandoff, model: String,
                                usage: TokenUsage?, since start: UInt64,
                                streamed: Bool, status: Int, cacheHit: Bool = false) {
        guard let onCompletion else { return }
        onCompletion(CompletionEvent(
            correlationID: handoff.correlationID,
            principal: handoff.principal,
            model: model,
            usage: usage,
            upstreamMilliseconds: Double(DispatchTime.now().uptimeNanoseconds &- start) / 1_000_000,
            streamed: streamed,
            status: status,
            cacheHit: cacheHit))
    }

    private static func frame(_ payload: String, as framing: StreamFraming) -> String {
        switch framing {
        case .serverSentEvents: return "data: \(payload)\n\n"
        case .newlineDelimitedJSON: return payload + "\n"
        }
    }
}

/// Locked unmasking buffer. `StreamRewriter` is a mutating value and is driven
/// from the stream's background thread.
private final class RewriteState: @unchecked Sendable {
    private var rewriter: StreamRewriter
    /// The masked stream text for the cache. It cannot be reconstructed after
    /// unmasking.
    private var masked = ""
    private let lock = NSLock()

    init(session: MaskingSession) {
        self.rewriter = StreamRewriter(session: session)
    }

    func push(_ delta: String) -> String {
        lock.lock(); defer { lock.unlock() }
        masked += delta
        return rewriter.push(delta)
    }

    func flush() -> String {
        lock.lock(); defer { lock.unlock() }
        return rewriter.flush()
    }

    func maskedText() -> String {
        lock.lock(); defer { lock.unlock() }
        return masked
    }
}

/// Stamps the correlation ID as `X-Correlation-ID` on every response of a call.
///
/// A decorator, because the response sites are scattered and none may be
/// missed. The ID is the one in `AuditEvent` and `CompletionEvent`, which
/// links a client report to the log.
final class CorrelatedResponder: HTTPResponder, @unchecked Sendable {
    static let headerName = "X-Correlation-ID"

    private let base: any HTTPResponder
    private let correlationID: String

    init(_ base: any HTTPResponder, correlationID: String) {
        self.base = base
        self.correlationID = correlationID
    }

    func respond(status: Int, contentType: String, body: Data, extraHeaders: [String: String]) {
        var headers = extraHeaders
        headers[Self.headerName] = correlationID
        base.respond(status: status, contentType: contentType, body: body, extraHeaders: headers)
    }

    func beginStream(contentType: String, extraHeaders: [String: String]) {
        var headers = extraHeaders
        headers[Self.headerName] = correlationID
        base.beginStream(contentType: contentType, extraHeaders: headers)
    }

    @discardableResult
    func writeChunk(_ text: String) -> Bool { base.writeChunk(text) }

    func endStream() { base.endStream() }
}
