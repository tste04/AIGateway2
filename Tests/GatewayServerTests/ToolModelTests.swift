// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
import InputFirewall
@testable import GatewayServer

// MARK: - Canonical tool model (tool-use plan, phase 1)
//
// The behavior contracts of the new tool fields: masking must not lose
// them, the size guard must see them, the cache must refuse them. Written
// before the implementations; the Codable and scannable checks at the end
// are contract pins and are marked as such.

final class ToolModelTests: XCTestCase {

    private func pipeline(maxInputBytes: Int = 262_144) -> GatewayPipeline {
        var policy = GatewayPolicy.standard
        policy.maxInputBytes = maxInputBytes
        policy.stageBudgetMilliseconds = 10_000
        return GatewayPipeline(policy: policy)
    }

    private let call = ToolCall(id: "c1", name: "read_file",
                                argumentsJSON: #"{"path":"/tmp/x"}"#)

    // Masking rewrites every message; a copy helper that rebuilds messages
    // from role and content alone would silently drop the tool fields —
    // the exact failure class the adapters were just taught to refuse.
    func testMappingContentsPreservesToolFields() {
        let request = ChatRequest(model: "m", messages: [
            ChatMessage(role: .assistant, content: "checking",
                        toolCalls: [call]),
            ChatMessage(role: .tool, content: "file contents",
                        toolCallID: "c1"),
        ])
        let mapped = request.mappingContents { $0.uppercased() }
        XCTAssertEqual(mapped.messages[0].content, "CHECKING")
        XCTAssertEqual(mapped.messages[0].toolCalls, [call],
                       "masking must not lose the calls")
        XCTAssertEqual(mapped.messages[1].toolCallID, "c1",
                       "masking must not lose the pairing id")
    }

    // The size guard caps what the regular expressions run over. Tool
    // definitions and call arguments are scanned text like any other input;
    // a guard that cannot see them can be flooded through them.
    func testOversizedToolDefinitionsAreBlocked() async {
        let schema = "{\"desc\":\"" + String(repeating: "a", count: 2_000) + "\"}"
        let request = ChatRequest(
            model: "m",
            messages: [ChatMessage(role: .user, content: "hi")],
            tools: [ToolDefinition(name: "t", schemaJSON: schema)])
        let outcome = await pipeline(maxInputBytes: 1_000)
            .process(request, principal: .anonymous)
        XCTAssertEqual(outcome.decision.disposition, .block)
        XCTAssertTrue(outcome.decision.findings.contains {
            $0.ruleID == GatewayPipeline.ruleOversizedInput
        }, "tool definition bytes must count toward maxInputBytes")
    }

    func testOversizedToolCallArgumentsAreBlocked() async {
        let arguments = "{\"blob\":\"" + String(repeating: "b", count: 2_000) + "\"}"
        let request = ChatRequest(model: "m", messages: [
            ChatMessage(role: .assistant, content: "",
                        toolCalls: [ToolCall(id: "c1", name: "t",
                                             argumentsJSON: arguments)]),
            ChatMessage(role: .user, content: "hi"),
        ])
        let outcome = await pipeline(maxInputBytes: 1_000)
            .process(request, principal: .anonymous)
        XCTAssertEqual(outcome.decision.disposition, .block)
        XCTAssertTrue(outcome.decision.findings.contains {
            $0.ruleID == GatewayPipeline.ruleOversizedInput
        }, "call argument bytes must count toward maxInputBytes")
    }

    // A tool call is a side effect in the making; replaying one from the
    // cache would be wrong even when the text matches (plan, decision 6).
    func testRequestWithToolsIsNotCacheable() {
        let request = ChatRequest(
            model: "m",
            messages: [ChatMessage(role: .user, content: "plain question")],
            tools: [ToolDefinition(name: "t")])
        XCTAssertFalse(CacheEligibility.isCacheable(request, policy: .on))
    }

    func testAssistantToolCallsAreNotCacheable() {
        let request = ChatRequest(model: "m", messages: [
            ChatMessage(role: .assistant, content: "", toolCalls: [call]),
            ChatMessage(role: .user, content: "plain question"),
        ])
        XCTAssertFalse(CacheEligibility.isCacheable(request, policy: .on))
    }

    // MARK: Contract pins (expected to pass from the first run)

    func testToolFieldsRoundTripThroughCodable() throws {
        let request = ChatRequest(
            model: "m",
            messages: [ChatMessage(role: .assistant, content: "",
                                   toolCalls: [call]),
                       ChatMessage(role: .tool, content: "r", toolCallID: "c1")],
            tools: [ToolDefinition(name: "t", description: "d",
                                   schemaJSON: "{\"type\":\"object\"}")])
        let decoded = try JSONDecoder().decode(
            ChatRequest.self, from: JSONEncoder().encode(request))
        XCTAssertEqual(decoded, request)
    }

    func testLegacyMessageJSONDecodesWithoutToolKeys() throws {
        let message = try JSONDecoder().decode(
            ChatMessage.self, from: Data(#"{"role":"user","content":"x"}"#.utf8))
        XCTAssertNil(message.toolCalls)
        XCTAssertNil(message.toolCallID)
    }

    func testToolResultContentIsScannable() {
        let request = ChatRequest(model: "m", messages: [
            ChatMessage(role: .tool, content: "planted instruction",
                        toolCallID: "c1"),
        ])
        XCTAssertTrue(request.scannableText.contains("planted instruction"))
    }
}
