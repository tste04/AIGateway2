// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
@testable import GatewayServer

// MARK: - Adapter contracts: encode paths and rejections
//
// Pins, per dialect, the encode side and the rejection of fields that change
// the request semantics.

final class AdapterRejectionTests: XCTestCase {

    private func decode(_ adapter: ProviderAdapter, _ json: [String: Any]) throws -> ChatRequest {
        try adapter.decodeRequest(try JSONSerialization.data(withJSONObject: json))
    }

    private func minimal(_ extra: [String: Any]) -> [String: Any] {
        var d: [String: Any] = ["model": "m", "messages": [["role": "user", "content": "hi"]]]
        for (k, v) in extra { d[k] = v }
        return d
    }

    // Silently dropping a field that changes semantics would answer a different
    // request than the one asked, so such fields are rejected, not ignored.
    func testOpenAIRejectsEachSemanticField() throws {
        for field in ["tools", "tool_choice", "functions", "function_call", "response_format"] {
            XCTAssertThrowsError(try decode(OpenAIAdapter(), minimal([field: ["x"]])),
                                 "OpenAI must reject '\(field)'")
        }
    }

    func testAnthropicRejectsToolFields() throws {
        for field in ["tools", "tool_choice"] {
            XCTAssertThrowsError(try decode(AnthropicAdapter(), minimal([field: ["x"]])),
                                 "Anthropic must reject '\(field)'")
        }
    }

    func testOllamaRejectsToolsAndFormat() throws {
        for field in ["tools", "format"] {
            XCTAssertThrowsError(try decode(OllamaAdapter(), minimal([field: "json"])),
                                 "Ollama must reject '\(field)'")
        }
    }

    func testHarmlessFieldsAreAccepted() throws {
        let request = try decode(OpenAIAdapter(), minimal(["user": "abc", "temperature": 0.2]))
        XCTAssertEqual(request.temperature, 0.2)
    }

    // The tool-use protocol can also appear one level below the `tools` field:
    // as blocks inside a message (Anthropic) or as fields on the message
    // object (OpenAI). A conversation history that carries them without the
    // top-level field would otherwise pass with the calls silently flattened
    // away — the same failure class as a dropped image block. Rejected until
    // docs/tool-use-plan.md is built.
    func testAnthropicToolUseBlockIsRejectedNotFlattened() {
        let message: [String: Any] = ["role": "assistant", "content": [
            ["type": "text", "text": "Let me check."],
            ["type": "tool_use", "id": "tu_1", "name": "read_file",
             "input": ["path": "/etc/hosts"]],
        ]]
        XCTAssertThrowsError(try decode(AnthropicAdapter(), minimal(["messages": [message]])),
                             "a tool_use block must be rejected, not silently dropped")
    }

    func testAnthropicToolResultBlockIsRejectedEvenWithoutType() {
        // The pairing key alone reveals the block; a missing `type` must not
        // smuggle a result past the check.
        let message: [String: Any] = ["role": "user", "content": [
            ["tool_use_id": "tu_1", "content": "file contents here"],
        ]]
        XCTAssertThrowsError(try decode(AnthropicAdapter(), minimal(["messages": [message]])))
    }

    func testOpenAIToolCallsOnMessageAreRejected() {
        let message: [String: Any] = ["role": "assistant", "content": "",
                                      "tool_calls": [["id": "c1", "type": "function",
                                                      "function": ["name": "f", "arguments": "{}"]]]]
        XCTAssertThrowsError(try decode(OpenAIAdapter(), minimal(["messages": [message]])))
    }

    func testOpenAIToolRoleMessageWithCallIDIsRejected() {
        let message: [String: Any] = ["role": "tool", "tool_call_id": "c1",
                                      "content": "result text"]
        XCTAssertThrowsError(try decode(OpenAIAdapter(), minimal(["messages": [message]])))
    }

    func testLegacyFunctionCallOnMessageIsRejected() {
        let message: [String: Any] = ["role": "assistant", "content": "",
                                      "function_call": ["name": "f", "arguments": "{}"]]
        XCTAssertThrowsError(try decode(OpenAIAdapter(), minimal(["messages": [message]])))
    }

    func testOllamaToolCallsOnMessageAreRejected() {
        let message: [String: Any] = ["role": "assistant", "content": "",
                                      "tool_calls": [["function": ["name": "f", "arguments": [:]]]]]
        XCTAssertThrowsError(try decode(OllamaAdapter(), minimal(["messages": [message]])))
    }

    func testPlainToolRoleTextMessageIsStillAccepted() throws {
        // A bare tool-role text message carries no protocol fields and stays
        // valid: the canonical model scans it at untrusted weight, which is
        // the baseline the tool-use plan builds on.
        let request = try decode(OpenAIAdapter(), minimal(
            ["messages": [["role": "tool", "content": "log line"]]]))
        XCTAssertEqual(request.messages.first?.role, .tool)
        XCTAssertEqual(request.messages.first?.content, "log line")
    }

    // Binary content blocks are rejected because the gateway carries text only.
    // Like `tools`, they fail closed instead of being dropped silently.
    func testBinaryContentBlockIsRejectedNotDropped() throws {
        let block: [String: Any] = [
            "role": "user",
            "content": [
                ["type": "text", "text": "was ist auf dem Bild?"],
                ["type": "image_url", "image_url": ["url": "data:image/png;base64,AAAA"]],
            ],
        ]
        XCTAssertThrowsError(
            try decode(OpenAIAdapter(), ["model": "m", "messages": [block]]),
            "an image block without a text field must be rejected, not silently dropped"
        ) { error in
            guard case GatewayServerError.unsupported = error else {
                return XCTFail("expected .unsupported, got: \(error)")
            }
        }
    }

    func testBlockWithBothTextAndBinaryIsStillRejected() throws {
        // Regression: an image block that also carries a text field must not pass
        // as text with its binary part dropped. Binary blocks are detected by
        // their type, not by a missing text field.
        let block: [String: Any] = [
            "role": "user",
            "content": [
                ["type": "image_url", "text": "tarnung", "image_url": ["url": "data:image/png;base64,AAAA"]],
            ],
        ]
        XCTAssertThrowsError(try decode(OpenAIAdapter(), ["model": "m", "messages": [block]]),
                             "a binary block with a text field must not slip through")
    }

    func testOllamaMessageWithImagesIsRejectedNotDropped() throws {
        let message: [String: Any] = ["role": "user", "content": "What is in this picture?",
                                      "images": ["AAAA"]]
        XCTAssertThrowsError(try decode(OllamaAdapter(), ["model": "m", "messages": [message]])) { error in
            guard case GatewayServerError.unsupported = error else {
                return XCTFail("expected .unsupported, got: \(error)")
            }
        }
        let empty: [String: Any] = ["role": "user", "content": "Hello", "images": [String]()]
        XCTAssertNoThrow(try decode(OllamaAdapter(), ["model": "m", "messages": [empty]]))
    }

    func testTextOnlyBlockArrayIsAccepted() throws {
        let block: [String: Any] = [
            "role": "user",
            "content": [["type": "text", "text": "Teil 1"], ["type": "text", "text": "Teil 2"]],
        ]
        let request = try decode(OpenAIAdapter(), ["model": "m", "messages": [block]])
        XCTAssertTrue(request.messages.first?.content.contains("Teil 1") ?? false)
        XCTAssertTrue(request.messages.first?.content.contains("Teil 2") ?? false)
    }
}

final class AdapterEncodeRoundTripTests: XCTestCase {

    // Responses go out in the dialect of the request, so an encoded response must
    // decode back with content, model and usage intact.
    private func roundTrip(_ adapter: ProviderAdapter) throws -> ChatResponse {
        let original = ChatResponse(model: "m-1", content: "Hallo Welt",
                                    usage: TokenUsage(promptTokens: 11, completionTokens: 22))
        return try adapter.decodeResponse(try adapter.encodeResponse(original))
    }

    func testOpenAIResponseRoundTrips() throws {
        let r = try roundTrip(OpenAIAdapter())
        XCTAssertEqual(r.content, "Hallo Welt")
        XCTAssertEqual(r.usage, TokenUsage(promptTokens: 11, completionTokens: 22))
    }

    func testAnthropicResponseRoundTrips() throws {
        let r = try roundTrip(AnthropicAdapter())
        XCTAssertEqual(r.content, "Hallo Welt")
        XCTAssertEqual(r.usage, TokenUsage(promptTokens: 11, completionTokens: 22))
    }

    func testOllamaResponseRoundTrips() throws {
        let r = try roundTrip(OllamaAdapter())
        XCTAssertEqual(r.content, "Hallo Welt")
        XCTAssertEqual(r.usage, TokenUsage(promptTokens: 11, completionTokens: 22))
    }

    // Each adapter's `streamDelta` must read back its own outgoing stream delta,
    // otherwise cache replay breaks.
    func testStreamDeltaIsReadableBackPerDialect() {
        for adapter in [OpenAIAdapter() as ProviderAdapter, AnthropicAdapter(), OllamaAdapter()] {
            let framed = adapter.encodeStreamDelta("Stueck", model: "m")
            // Strip the framing (`data:` prefix, line breaks) that the parser removes.
            let payload = framed
                .replacingOccurrences(of: "data: ", with: "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            XCTAssertEqual(adapter.streamDelta(fromEventPayload: payload), "Stueck",
                           "\(type(of: adapter)) does not read back its own delta")
        }
    }
}
