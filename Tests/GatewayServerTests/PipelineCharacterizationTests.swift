// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
import InputFirewall
@testable import GatewayServer

// MARK: - Characterization: stage order as a contract
//
// These tests pin the observable stage sequence, so that changes to the
// pipeline internals cannot alter it unnoticed.

final class PipelineCharacterizationTests: XCTestCase {

    private func pipeline(malware: Bool = false, pii: Bool = false, dlp: Bool = false,
                          cache: SemanticCache? = nil,
                          budget: Double = 10_000,
                          failureMode: FailureMode = .failClosed) -> GatewayPipeline {
        var policy = GatewayPolicy.standard
        policy.stageBudgetMilliseconds = budget
        policy.failureMode = failureMode
        return GatewayPipeline(
            pii: pii ? PIIGate(policy: .gatewayDefault, baseDirectory: nil) : nil,
            malware: malware ? StructuralPayloadScanner() : nil,
            dlp: dlp ? DLPScanner() : nil,
            policy: policy,
            cache: cache)
    }

    private func request(_ content: String = "Wie funktioniert Routing?",
                         attachment: Bool = false) -> ChatRequest {
        ChatRequest(model: "m",
                    messages: [ChatMessage(role: .user, content: content)],
                    attachments: attachment
                        ? [Attachment(name: "bild.png", mediaType: "image/png",
                                      bytes: Data([0x89, 0x50, 0x4E, 0x47] + Array(repeating: 0x41, count: 12)))]
                        : [])
    }

    func testFullStackRunsInTheBindingOrder() async {
        // All stages active: the complete order, see docs/architecture.md.
        let outcome = await pipeline(malware: true, pii: true, dlp: true,
                                     cache: SemanticCache(policy: .on))
            .process(request(attachment: true), principal: .anonymous)
        XCTAssertEqual(outcome.decision.timings.map(\.stage),
                       ["malware", "injection", "pii", "dlp", "cache"])
        XCTAssertEqual(outcome.decision.disposition, .allow)
    }

    func testEachOptionalStageDropsOutCleanly() async {
        // Every subset keeps the relative order of the remaining stages.
        let combinations: [(malware: Bool, pii: Bool, dlp: Bool, expected: [String])] = [
            (false, false, false, ["injection"]),
            (true, false, false, ["malware", "injection"]),
            (false, true, false, ["injection", "pii"]),
            (false, false, true, ["injection", "dlp"]),
            (true, true, true, ["malware", "injection", "pii", "dlp"]),
        ]
        for combo in combinations {
            let outcome = await pipeline(malware: combo.malware, pii: combo.pii, dlp: combo.dlp)
                .process(request(attachment: combo.malware), principal: .anonymous)
            XCTAssertEqual(outcome.decision.timings.map(\.stage), combo.expected,
                           "combination \(combo)")
        }
    }

    func testMalwareStageIsSkippedWithoutAttachments() async {
        // Configured but no attachment: the stage does not run and has no
        // timing entry.
        let outcome = await pipeline(malware: true).process(request(), principal: .anonymous)
        XCTAssertEqual(outcome.decision.timings.map(\.stage), ["injection"])
    }

    // MARK: Stage budget

    func testFailOpenLetsThroughButMarksEveryStageAndTheDecision() async {
        // Budget 0: every stage exceeds it. failOpen lets the request through,
        // but that decision was made without a complete scan and must show as
        // `degraded` in the audit, per stage and overall.
        let outcome = await pipeline(malware: true, pii: true, dlp: true,
                                     budget: 0, failureMode: .failOpen)
            .process(request(attachment: true), principal: .anonymous)

        XCTAssertNotNil(outcome.forward, "failOpen does not block")
        XCTAssertTrue(outcome.decision.degraded)
        XCTAssertEqual(outcome.decision.timings.count, 4)
        for timing in outcome.decision.timings {
            XCTAssertTrue(timing.timedOut, "stage \(timing.stage) must have exceeded its budget")
        }
        XCTAssertFalse(outcome.decision.findings.contains { $0.ruleID == "GW-002" },
                       "failOpen produces no block finding")
    }

    func testFailClosedStopsAtTheFirstStageOverBudget() async {
        // failClosed: the first stage over budget ends the run and later
        // stages do not start. Without an attachment that stage is injection.
        let outcome = await pipeline(pii: true, dlp: true, budget: 0)
            .process(request(), principal: .anonymous)

        XCTAssertEqual(outcome.decision.disposition, .block)
        XCTAssertTrue(outcome.decision.findings.contains { $0.ruleID == "GW-002" })
        XCTAssertEqual(outcome.decision.timings.map(\.stage), ["injection"],
                       "no further stage may run after the budget block")
        XCTAssertNil(outcome.forward)
    }

    func testFailClosedStopsAtMalwareWhenAttachmentsArePresent() async {
        // With an attachment the malware stage runs first, so the budget
        // block applies there.
        let outcome = await pipeline(malware: true, pii: true, budget: 0)
            .process(request(attachment: true), principal: .anonymous)

        XCTAssertEqual(outcome.decision.disposition, .block)
        XCTAssertTrue(outcome.decision.findings.contains { $0.ruleID == "GW-002" })
        XCTAssertEqual(outcome.decision.timings.map(\.stage), ["malware"])
    }
}

// MARK: - Provider stream state across chunk boundaries

final class ProviderStreamCollectorTests: XCTestCase {

    func testDeltasAreAssembledAcrossChunkBoundaries() {
        let state = ProviderDownstream.collector(for: OpenAIAdapter())

        let whole = state.consume(Data("data: {\"choices\":[{\"delta\":{\"content\":\"Hal\"}}]}\n\n".utf8))
        // An event line split across two chunks yields its delta with the
        // second chunk, exactly once.
        let half = state.consume(Data("data: {\"choices\":[{\"delta\":{\"con".utf8))
        let rest = state.consume(Data("tent\":\"lo\"}}]}\n\n".utf8))

        XCTAssertEqual(whole, ["Hal"])
        XCTAssertEqual(half, [])
        XCTAssertEqual(rest, ["lo"])
    }

    func testSplitUsageReportsAreMerged() {
        // Some dialects report input and output usage in separate events.
        // The collector merges them field by field.
        let state = ProviderDownstream.collector(for: OpenAIAdapter())
        _ = state.consume(Data("data: {\"usage\":{\"prompt_tokens\":7}}\n\n".utf8))
        _ = state.consume(Data("data: {\"usage\":{\"completion_tokens\":9}}\n\n".utf8))
        XCTAssertEqual(state.reportedUsage(), TokenUsage(promptTokens: 7, completionTokens: 9))
    }

    func testTerminatorYieldsNoDelta() {
        let state = ProviderDownstream.collector(for: OpenAIAdapter())
        XCTAssertEqual(state.consume(Data("data: [DONE]\n\n".utf8)), [])
    }
}

// MARK: - Library surface without internal use
//
// The gateway does not use these symbols itself. They exist for hosts that
// embed the library, so each gets one test to keep it from breaking unnoticed.

final class LibrarySurfaceTests: XCTestCase {

    func testMappingContentsTransformsEveryMessage() {
        let request = ChatRequest(model: "m", messages: [
            ChatMessage(role: .system, content: "a"),
            ChatMessage(role: .user, content: "b"),
        ])
        let upper = request.mappingContents { $0.uppercased() }
        XCTAssertEqual(upper.messages.map(\.content), ["A", "B"])
        XCTAssertEqual(upper.messages.map(\.role), [.system, .user], "roles stay unchanged")
    }

    func testLastUserMessageSkipsTrailingAssistantTurns() {
        let request = ChatRequest(model: "m", messages: [
            ChatMessage(role: .user, content: "erste Frage"),
            ChatMessage(role: .assistant, content: "Antwort"),
            ChatMessage(role: .user, content: "zweite Frage"),
            ChatMessage(role: .assistant, content: "noch eine Antwort"),
        ])
        XCTAssertEqual(request.lastUserMessage, "zweite Frage")
        XCTAssertNil(ChatRequest(model: "m", messages: []).lastUserMessage)
    }

    func testResetStatisticsStartsANewCountingPeriod() async {
        let cache = SemanticCache(policy: .on)
        _ = await cache.lookup(key: CacheKey(partition: "p", model: "m", prompt: "x",
                                             temperature: nil, maxTokens: nil),
                               embedding: nil, entities: EntitySignature(terms: []))
        await cache.resetStatistics()
        let stats = await cache.statistics()
        XCTAssertEqual(stats, CacheStatistics())
    }

    func testRateGuardRemoveAllForgetsEveryBucket() async {
        let rate = RateGuard(policy: RateLimitPolicy(enabled: true, requestsPerInterval: 0, burst: 1))
        let caller = Principal(subject: "s")
        _ = await rate.admit(caller)
        await rate.removeAll()
        let count = await rate.count()
        let verdict = await rate.admit(caller)
        XCTAssertEqual(count, 0)
        XCTAssertEqual(verdict, .allowed)
    }

    func testExtendSessionReachesTheStore() async {
        var policy = GatewayPolicy.standard
        policy.stageBudgetMilliseconds = 10_000
        let pipeline = GatewayPipeline(
            pii: PIIGate(policy: .gatewayDefault, baseDirectory: nil),
            policy: policy,
            sessions: MaskingSessionStore())
        _ = await pipeline.process(
            ChatRequest(model: "m", messages: [ChatMessage(role: .user, content: "Frau Anna Schmidt")]),
            principal: .anonymous, correlationID: "c-extend")

        let extended = await pipeline.extendSession(correlationID: "c-extend", partition: "-|")
        let foreign = await pipeline.extendSession(correlationID: "c-extend", partition: "andere|")
        XCTAssertTrue(extended)
        XCTAssertFalse(foreign, "another partition must not extend the session")
    }
}
