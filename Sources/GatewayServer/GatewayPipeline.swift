// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import Dispatch
import GatewayCore
import InputFirewall

// MARK: - Pipeline
//
// Stage order (see docs/architecture.md). Identity and the rate guard run
// earlier, in `GatewayService`:
//
//   size guard -> malware -> injection -> secrets -> PII masking -> DLP
//     -> semantic cache
//
// Each stage works on the output of the previous one, and the output of the
// last stage is what gets forwarded.

public actor GatewayPipeline {

    /// What the response path needs to store the response in the cache.
    public struct CacheTicket: Sendable {
        public let key: CacheKey
        public let embedding: [Double]?
        public let entities: EntitySignature
    }

    public struct Outcome: Sendable {
        public let decision: GatewayDecision
        public let audit: AuditEvent
        /// The request to forward, or `nil` if it was blocked.
        public let forward: ChatRequest?
        /// Placeholder mapping for unmasking the response.
        public let session: MaskingSession
        /// Cached response, still masked. If set, no upstream call is made.
        public let cached: ChatResponse?
        /// Set if the response should be stored. `nil` on a hit, for requests
        /// that are not cacheable, and without a cache.
        public let cacheTicket: CacheTicket?

        init(decision: GatewayDecision, audit: AuditEvent, forward: ChatRequest?,
             session: MaskingSession, cached: ChatResponse? = nil,
             cacheTicket: CacheTicket? = nil) {
            self.decision = decision
            self.audit = audit
            self.forward = forward
            self.session = session
            self.cached = cached
            self.cacheTicket = cacheTicket
        }
    }

    private let injection: InjectionScanner
    /// Runs before PII masking. A credential that the PII stage has partly
    /// replaced no longer matches its pattern.
    private let secrets: DLPScanner?
    private let pii: PIIGate?
    /// Runs before the injection stage, so an attachment is checked before
    /// anything parses it.
    private let malware: PayloadScanner?
    /// Runs after PII masking. Its redaction is one-way and would otherwise
    /// remove text the masking round trip still has to restore.
    private let dlp: DLPScanner?
    private let policy: GatewayPolicy
    private let cache: SemanticCache?
    private let embedder: Embedder?
    /// Optional store for masking sessions that outlive the call (agent loop,
    /// human approval). Without it the caller carries the session.
    private let sessions: MaskingSessionStore?
    /// Optional quarantine. Without it the payload-free audit is the only trace.
    private let quarantine: Quarantine?
    /// Embedder circuit breaker state, shared across requests.
    private var embedderFailures = 0
    private var embedderOpenUntil: Date?
    /// An embed call is pending. Keeps reentrant callers from piling into a
    /// possibly hanging embedder.
    private var embedderInFlight = false

    public init(injection: InjectionScanner = InjectionScanner(),
                secrets: DLPScanner? = nil,
                pii: PIIGate? = nil,
                malware: PayloadScanner? = nil,
                dlp: DLPScanner? = nil,
                policy: GatewayPolicy = .standard,
                cache: SemanticCache? = nil,
                embedder: Embedder? = nil,
                sessions: MaskingSessionStore? = nil,
                quarantine: Quarantine? = nil) {
        self.injection = injection
        self.secrets = secrets
        self.pii = pii
        self.malware = malware
        self.dlp = dlp
        self.policy = policy
        self.cache = cache
        self.embedder = embedder
        self.sessions = sessions
        self.quarantine = quarantine
    }

    /// Trust level derived from the message role. Tool output is untrusted:
    /// foreign content returned by a tool and read as an instruction is the
    /// main attack path in an agent loop.
    public static func trust(for role: ChatMessage.Role) -> SourceTrust {
        switch role {
        case .system: return .trusted
        case .user, .assistant: return .neutral
        case .tool: return .untrusted
        }
    }

    /// Trust level after the policy cap. With `capClientSystemTrust` a message
    /// the client declares as `system` counts as `neutral`, because the gateway
    /// cannot verify that the application produced it.
    private func effectiveTrust(for role: ChatMessage.Role) -> SourceTrust {
        if policy.capClientSystemTrust, role == .system { return .neutral }
        return Self.trust(for: role)
    }

    public func process(_ request: ChatRequest,
                        principal: Principal,
                        correlationID: String = UUID().uuidString) async -> Outcome {
        var findings: [Finding] = []
        var timings: [StageTiming] = []
        var worstRisk = 0.0
        // Taken from `ScanResult.wasModified`. Comparing messages would miss a
        // sanitization that happens to produce the same text.
        var wasModified = false

        // Size guard, before any rule set runs. The byte limit caps the text,
        // the message limit the number of scanner runs. Attachments count,
        // otherwise a large image would pass because it is not text.
        let payloadBytes = request.scannableText.utf8.count
            + request.attachments.reduce(0) { $0 + $1.bytes.count }
            + request.toolBytes
        if payloadBytes > policy.maxInputBytes {
            let finding = Finding(
                ruleID: Self.ruleOversizedInput, category: .anomaly, severity: .high, weight: 1.0,
                message: "request exceeds maxInputBytes (\(payloadBytes) > \(policy.maxInputBytes))")
            return await blocked(correlationID: correlationID, principal: principal, model: request.model,
                                 findings: [finding], risk: 1.0,
                                 content: "", timings: [], bytes: payloadBytes)
        }
        if request.messages.count > policy.maxMessages {
            let finding = Finding(
                ruleID: Self.ruleTooManyMessages, category: .anomaly, severity: .high, weight: 1.0,
                message: "request exceeds maxMessages (\(request.messages.count) > \(policy.maxMessages))")
            return await blocked(correlationID: correlationID, principal: principal, model: request.model,
                                 findings: [finding], risk: 1.0,
                                 content: "", timings: [], bytes: payloadBytes)
        }

        // Malware stage, before anything parses content: a rejected attachment
        // must never be decoded.
        if let malware, !request.attachments.isEmpty {
            let malwareStart = DispatchTime.now().uptimeNanoseconds
            var malwareRisk = 0.0
            for attachment in request.attachments {
                let result = await malware.scan(attachment.bytes,
                                                name: attachment.name,
                                                mediaType: attachment.mediaType)
                findings += result.findings
                malwareRisk = max(malwareRisk, policy.disposition(for: result).1)
            }
            worstRisk = max(worstRisk, malwareRisk)
            timings.append(budgetTiming(malware.stageName, since: malwareStart))

            if let stop = await verdictAfterStage(
                correlationID: correlationID, principal: principal, model: request.model,
                findings: &findings, risk: worstRisk, content: request.scannableText,
                timings: timings, bytes: payloadBytes) { return stop }
        }

        // Injection stage, per message, with provenance derived from the role.
        // The sanitized text is carried forward, otherwise the characters used
        // to disguise instructions would still reach the provider.
        var sanitized = request
        var scanned: [ChatMessage] = []
        let injectionStart = DispatchTime.now().uptimeNanoseconds
        for message in request.messages {
            let result = injection.scan(message.content, trust: effectiveTrust(for: message.role))
            findings += result.findings
            worstRisk = max(worstRisk, policy.disposition(for: result).1)
            wasModified = wasModified || result.wasModified
            // Copy and mutate: a rebuild from role and content would strip
            // fields beyond them (tool calls, pairing ids) on the real path.
            var rewritten = message
            rewritten.content = result.content
            scanned.append(rewritten)
        }
        sanitized.messages = scanned
        timings.append(budgetTiming(injection.stageName, since: injectionStart))

        // A block decision carries the original text, so quarantine sees the
        // attack as it arrived.
        if let stop = await verdictAfterStage(
            correlationID: correlationID, principal: principal, model: request.model,
            findings: &findings, risk: worstRisk, content: request.scannableText,
            timings: timings, bytes: payloadBytes) { return stop }

        var forwarded = sanitized

        // Secret redaction, before PII masking: both stages rewrite text, and
        // a credential the PII stage has partly replaced would pass unredacted.
        if let secrets {
            worstRisk = max(worstRisk, redact(&forwarded, with: secrets, findings: &findings,
                                              wasModified: &wasModified, timings: &timings))
            if let stop = await verdictAfterStage(
                correlationID: correlationID, principal: principal, model: request.model,
                findings: &findings, risk: worstRisk, content: request.scannableText,
                timings: timings, bytes: payloadBytes) { return stop }
        }

        // PII masking, before the cache key is built: no original values in the
        // cache index. The vault is the one of the caller's cache partition, so
        // placeholders and learned names stay within that partition.
        var mapping: [String: String] = [:]
        if let pii {
            let piiStart = DispatchTime.now().uptimeNanoseconds
            // Masking runs on the sanitized text, so a disguised character
            // inside a name cannot make the PII stage miss it.
            //
            // No `sparingQuery`: in the gateway the user question is part of the
            // masked content, and a name left in cleartext next to its token
            // would expose the mapping to the provider.
            var masked: [ChatMessage] = []
            var piiRisk = 0.0
            for message in forwarded.messages {
                let outcome = await pii.mask(message.content,
                                             partition: principal.cachePartition)
                findings += outcome.scan.findings
                piiRisk = max(piiRisk, policy.disposition(for: outcome.scan).1)
                wasModified = wasModified || outcome.scan.wasModified
                // The vault issues stable tokens, so colliding keys carry the
                // same value.
                mapping.merge(outcome.session.mapping) { current, _ in current }
                var rewritten = message
                rewritten.content = outcome.maskedContent
                masked.append(rewritten)
            }
            forwarded.messages = masked
            worstRisk = max(worstRisk, piiRisk)
            timings.append(budgetTiming(pii.stageName, since: piiStart))

            // In practice only the density guard set to `abstain` blocks here.
            if let stop = await verdictAfterStage(
                correlationID: correlationID, principal: principal, model: request.model,
                findings: &findings, risk: worstRisk, content: request.scannableText,
                timings: timings, bytes: payloadBytes) { return stop }
        }

        // DLP stage, after masking: its redaction is one-way and must not remove
        // text the masking round trip still has to restore.
        if let dlp {
            worstRisk = max(worstRisk, redact(&forwarded, with: dlp, findings: &findings,
                                              wasModified: &wasModified, timings: &timings))
            if let stop = await verdictAfterStage(
                correlationID: correlationID, principal: principal, model: request.model,
                findings: &findings, risk: worstRisk, content: request.scannableText,
                timings: timings, bytes: payloadBytes) { return stop }
        }

        // Semantic cache lookup: after the firewall stages (otherwise poisoned
        // prompts could fill the cache and be served past them) and after
        // masking (no original values in the index).
        //
        // The cache saves cost and protects nothing, so it is exempt from the
        // fail-closed budget and never marks a decision `degraded`. Its only
        // failure outcome is a miss.
        var cached: ChatResponse?
        var ticket: CacheTicket?
        if let cache, cache.isCacheable(forwarded) {
            let cacheStart = DispatchTime.now().uptimeNanoseconds
            let key = CacheKey(partition: principal.cachePartition, request: forwarded)
            let entities = EntitySignature.of(key.prompt)
            // Network I/O stays outside the cache actor, which would serialize
            // every lookup behind it.
            let vector = await embedding(for: key.prompt, policy: cache.policy)
            if let hit = await cache.lookup(key: key, embedding: vector, entities: entities) {
                cached = hit.response
            } else {
                ticket = CacheTicket(key: key, embedding: vector, entities: entities)
            }
            timings.append(StageTiming(stage: "cache",
                                       milliseconds: elapsed(since: cacheStart),
                                       timedOut: false))
        }

        let disposition: Disposition = wasModified ? .allowModified : .allow
        let decision = GatewayDecision(
            correlationID: correlationID, disposition: disposition, riskScore: worstRisk,
            findings: findings, content: forwarded.scannableText, timings: timings,
            degraded: Self.isDegraded(timings))

        // Near misses (allowed just below the threshold) are the most useful
        // samples for rule tuning.
        await quarantineIfCollected(decision, principal: principal, model: request.model,
                                    rawContent: request.scannableText)

        // Park the mapping if a store is configured. `Outcome.session` stays
        // populated because the proxy path needs it without a lookup.
        let session = MaskingSession(mapping: mapping)
        if let sessions {
            await sessions.park(session, correlationID: correlationID,
                                partition: principal.cachePartition)
        }

        return Outcome(decision: decision,
                       audit: AuditEvent(decision: decision, principal: principal,
                                         model: request.model),
                       forward: forwarded,
                       session: session,
                       cached: cached,
                       cacheTicket: ticket)
    }

    // MARK: - Parked mappings

    /// Returns the parked masking session, or `nil` if it is unknown, expired
    /// or owned by another partition. The caller then uses
    /// `MaskingSession.empty` and the response keeps its placeholders.
    public func session(correlationID: String, partition: String) async -> MaskingSession? {
        await sessions?.session(correlationID: correlationID, partition: partition)
    }

    /// Extends the session to the long TTL while the request awaits human
    /// approval.
    @discardableResult
    public func extendSession(correlationID: String, partition: String) async -> Bool {
        await sessions?.extend(correlationID: correlationID, partition: partition) ?? false
    }

    /// Releases the mapping once the response is out. The TTL is only the
    /// fallback.
    public func closeSession(correlationID: String, partition: String) async {
        await sessions?.close(correlationID: correlationID, partition: partition)
    }

    /// Returns the embedding vector for the prompt, or `nil`.
    ///
    /// Errors are swallowed: an embedder failure may cost a miss at most. A
    /// circuit breaker keeps a slow embedder from charging every cacheable
    /// request its full timeout: after `embedderFailureThreshold` consecutive
    /// failures the semantic match is off for `embedderCooldown`. The exact
    /// match needs no vector and keeps working.
    private func embedding(for prompt: String, policy cachePolicy: SemanticCachePolicy) async -> [Double]? {
        guard let embedder else { return nil }
        // At most one pending embed call. The actor is reentrant while `embed`
        // suspends, so parallel `process` calls would otherwise pile into a
        // hanging embedder before `embedderFailures` can count up.
        if embedderInFlight { return nil }
        if let openUntil = embedderOpenUntil {
            guard Date() >= openUntil else { return nil }
            // Cooldown over: the breaker closes and the embedder is asked again.
            embedderOpenUntil = nil
        }
        embedderInFlight = true
        defer { embedderInFlight = false }
        do {
            let vector = try await embedder.embed(prompt)
            embedderFailures = 0
            return vector
        } catch {
            embedderFailures += 1
            if embedderFailures >= cachePolicy.embedderFailureThreshold {
                embedderOpenUntil = Date().addingTimeInterval(cachePolicy.embedderCooldown)
                embedderFailures = 0
            }
            return nil
        }
    }

    /// Stores the response for the ticket. `maskedResponse` must still carry
    /// placeholders (see `SemanticCache`).
    public func store(_ ticket: CacheTicket, maskedResponse: ChatResponse) async {
        await cache?.store(key: ticket.key, maskedResponse: maskedResponse,
                           embedding: ticket.embedding, entities: ticket.entities)
    }

    /// Cache counters, or `nil` without a cache, so that metrics can tell "no
    /// cache" from "no hits".
    public func cacheStatistics() async -> CacheStatistics? {
        await cache?.statistics()
    }

    /// Drops the cache entries of a partition, for example after permissions
    /// are revoked.
    @discardableResult
    public func invalidateCache(partition: String) async -> Int {
        await cache?.invalidate(partition: partition) ?? 0
    }

    /// Drops the cache entries of a model, for example after a version change.
    @discardableResult
    public func invalidateCache(model: String) async -> Int {
        await cache?.invalidate(model: model) ?? 0
    }

    // MARK: - Stable rule IDs
    //
    // Changing them breaks suppressions and SIEM rules.

    public static let ruleOversizedInput: RuleID = "GW-001"
    public static let ruleStageBudgetExceeded: RuleID = "GW-002"
    public static let ruleTooManyMessages: RuleID = "GW-003"

    // MARK: - Helpers

    /// Runs a redaction scanner over every message, carries its output forward
    /// and records the stage timing. Returns the highest risk it reported.
    private func redact(_ request: inout ChatRequest, with scanner: DLPScanner,
                        findings: inout [Finding], wasModified: inout Bool,
                        timings: inout [StageTiming]) -> Double {
        let start = DispatchTime.now().uptimeNanoseconds
        var cleaned: [ChatMessage] = []
        var risk = 0.0
        for message in request.messages {
            let result = scanner.scan(message.content, trust: Self.trust(for: message.role))
            findings += result.findings
            risk = max(risk, policy.disposition(for: result).1)
            wasModified = wasModified || result.wasModified
            var rewritten = message
            rewritten.content = result.content
            cleaned.append(rewritten)
        }
        request.messages = cleaned
        timings.append(budgetTiming(scanner.stageName, since: start))
        return risk
    }

    /// Applies the block threshold and the stage budget after a stage.
    /// Returns the block outcome if processing stops here, otherwise `nil`.
    private func verdictAfterStage(correlationID: String, principal: Principal,
                                   model: String, findings: inout [Finding],
                                   risk: Double, content: String,
                                   timings: [StageTiming], bytes: Int) async -> Outcome? {
        if risk >= policy.blockThreshold {
            return await blocked(correlationID: correlationID, principal: principal,
                                 model: model, findings: findings, risk: risk,
                                 content: content, timings: timings, bytes: bytes)
        }
        if let timing = timings.last, timing.timedOut, policy.failureMode == .failClosed {
            findings.append(Self.budgetFinding(timing, budget: policy.stageBudgetMilliseconds))
            return await blocked(correlationID: correlationID, principal: principal,
                                 model: model, findings: findings, risk: 1.0,
                                 content: content, timings: timings, bytes: bytes)
        }
        return nil
    }

    private func blocked(correlationID: String, principal: Principal, model: String,
                         findings: [Finding], risk: Double, content: String,
                         timings: [StageTiming], bytes: Int) async -> Outcome {
        let decision = GatewayDecision(
            correlationID: correlationID, disposition: .block, riskScore: risk,
            findings: findings, content: content, timings: timings,
            degraded: Self.isDegraded(timings))
        await quarantineIfCollected(decision, principal: principal, model: model,
                                    rawContent: content)
        return Outcome(decision: decision,
                       audit: AuditEvent(decision: decision, principal: principal, model: model),
                       forward: nil,
                       session: .empty)
    }

    // MARK: - Quarantine

    /// Stores the sample if the policy collects it. `rawContent` is always the
    /// original text, and the detail level decides what is retained.
    private func quarantineIfCollected(_ decision: GatewayDecision,
                                       principal: Principal,
                                       model: String,
                                       rawContent: String) async {
        guard let quarantine,
              quarantine.policy.collects(disposition: decision.disposition,
                                         riskScore: decision.riskScore,
                                         blockThreshold: policy.blockThreshold)
        else { return }

        var detail = quarantine.policy.detail
        var content: String?
        switch detail {
        case .counts:
            content = nil
        case .raw:
            content = rawContent
        case .masked:
            // Without a PII stage nothing can be masked: downgrade to `.counts`
            // rather than store raw content. Credentials are redacted first,
            // as on the request path.
            if let pii {
                let text = secrets?.scan(rawContent, trust: .neutral).content ?? rawContent
                content = await pii.mask(text, partition: principal.cachePartition).maskedContent
            } else {
                detail = .counts
                content = nil
            }
        }

        // Deduplicate categories in stable order, as the audit does.
        var seen = Set<FindingCategory>()
        let now = Date()
        await quarantine.sink.store(QuarantineSample(
            correlationID: decision.correlationID,
            timestamp: now,
            principal: principal,
            model: model,
            disposition: decision.disposition,
            riskScore: decision.riskScore,
            ruleIDs: decision.findings.map(\.ruleID),
            categories: decision.findings.map(\.category).filter { seen.insert($0).inserted },
            detail: detail,
            content: content,
            expiresAt: now.addingTimeInterval(quarantine.policy.retention)))
    }

    /// Measures a finished stage against its budget.
    ///
    /// This assesses the result and cancels nothing: a runaway regex cannot be
    /// interrupted from outside in Swift. The size guard bounds the runtime of
    /// the rules, and the budget decides whether the result still counts.
    private func budgetTiming(_ stage: String, since start: UInt64) -> StageTiming {
        let milliseconds = elapsed(since: start)
        return StageTiming(stage: stage, milliseconds: milliseconds,
                           timedOut: milliseconds > policy.stageBudgetMilliseconds)
    }

    private static func budgetFinding(_ timing: StageTiming, budget: Double) -> Finding {
        Finding(
            ruleID: ruleStageBudgetExceeded, category: .anomaly, severity: .high, weight: 1.0,
            message: "stage '\(timing.stage)' exceeded budget "
                + "(\(String(format: "%.1f", timing.milliseconds)) ms > \(budget) ms)")
    }

    /// Whether a stage ran over budget, in either failure mode: under `failOpen`
    /// the request passes unchecked, and the audit must show that.
    private static func isDegraded(_ timings: [StageTiming]) -> Bool {
        timings.contains { $0.timedOut }
    }

    private func elapsed(since start: UInt64) -> Double {
        Double(DispatchTime.now().uptimeNanoseconds &- start) / 1_000_000
    }
}
