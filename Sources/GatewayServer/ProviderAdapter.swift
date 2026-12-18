// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Provider adapters
//
// An adapter translates between the canonical model and one provider dialect,
// in both directions, so a client can speak the OpenAI dialect while the
// gateway forwards to Anthropic.
//
// JSON goes through `JSONSerialization` rather than Codable models: the
// formats are irregular (Anthropic content is a string or an array, Ollama
// streams NDJSON instead of SSE) and tolerant reading matters more than
// strict typing.

public enum ProviderKind: String, Sendable, Codable, CaseIterable {
    case openai, anthropic, ollama
}

/// Framing of the response stream.
public enum StreamFraming: Sendable, Equatable {
    /// `data: {...}` per event (OpenAI ends the stream with `data: [DONE]`).
    case serverSentEvents
    /// One JSON line per event (Ollama).
    case newlineDelimitedJSON
}

public protocol ProviderAdapter: Sendable {
    var kind: ProviderKind { get }
    /// Inbound route that serves this dialect.
    var inboundPath: String { get }
    var framing: StreamFraming { get }

    func decodeRequest(_ data: Data) throws -> ChatRequest
    func encodeRequest(_ request: ChatRequest) throws -> Data
    func upstreamURL(base: URL) -> URL
    func authHeaders(apiKey: String?) -> [String: String]

    func decodeResponse(_ data: Data) throws -> ChatResponse
    func encodeResponse(_ response: ChatResponse) throws -> Data

    /// Extracts the text delta from an event payload, or `nil` if the event
    /// carries no text (control event, terminator, heartbeat).
    func streamDelta(fromEventPayload payload: String) -> String?
    /// Builds an event payload for the outgoing stream.
    func encodeStreamDelta(_ text: String, model: String) -> String
    /// Terminator payload of the outgoing stream, if the dialect has one.
    func streamTerminator(model: String) -> String?

    /// Extracts reported token usage from an event payload. Partial reports
    /// are allowed (Anthropic splits usage across two events). The caller
    /// combines them with `TokenUsage.merging`.
    func streamUsage(fromEventPayload payload: String) -> TokenUsage?

    /// Builds an error event for the outgoing stream. After `beginStream` an
    /// upstream error cannot become an HTTP status, and without an event an
    /// abort would look like a complete response.
    func encodeStreamError(_ message: String) -> String

    /// Detects an error event in the incoming upstream stream, or returns `nil`.
    /// A provider can answer with HTTP 200 and report the error in-band
    /// (`{"error": ...}`), which would otherwise pass as a complete response.
    func streamFailure(fromEventPayload payload: String) -> GatewayServerError?
}

public extension ProviderAdapter {
    /// Default for dialects that report no usage in the stream. Usage is never
    /// estimated.
    func streamUsage(fromEventPayload payload: String) -> TokenUsage? { nil }

    /// Generic form for dialects without an error format of their own.
    func encodeStreamError(_ message: String) -> String {
        JSONHelper.compactJSONLine(["error": message])
    }

    /// Covers the three built-in dialects: OpenAI and Anthropic send the error
    /// as an object, Ollama as a string. The HTTP status was 200, hence
    /// `status: 0`. The response path turns it into a 502.
    func streamFailure(fromEventPayload payload: String) -> GatewayServerError? {
        guard let data = payload.data(using: .utf8),
              let dict = try? JSONHelper.object(data) else { return nil }
        if let message = dict["error"] as? String {
            return .upstream(status: 0, body: message)
        }
        if let error = dict["error"] as? [String: Any] {
            return .upstream(status: 0, body: error["message"] as? String ?? "upstream stream error")
        }
        return nil
    }
}

// MARK: - Helpers

enum JSONHelper {
    static func object(_ data: Data) throws -> [String: Any] {
        guard let any = try? JSONSerialization.jsonObject(with: data),
              let dict = any as? [String: Any] else {
            throw GatewayServerError.malformedRequest("body is not a JSON object")
        }
        return dict
    }

    /// Rejects fields whose loss would change the meaning of the request (tool
    /// definitions, forced response formats). The canonical model cannot carry
    /// them, and dropping them silently would turn an agent request into a chat
    /// request whose response still looks valid.
    static func rejectSemanticFields(_ dict: [String: Any], _ fields: [String]) throws {
        if let present = fields.first(where: { dict[$0] != nil }) {
            throw GatewayServerError.unsupported(
                "field '\(present)' is not supported: this gateway forwards chat text only "
                + "and refuses to silently strip semantics-changing fields")
        }
    }

    static func data(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    static func compactJSONLine(_ object: [String: Any]) -> String {
        (try? String(data: JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
                     encoding: .utf8)) as? String ?? "{}"
    }

    /// Reads `content` as a string or as a block array (Anthropic allows both).
    static func flattenContent(_ value: Any?) -> String {
        if let s = value as? String { return s }
        if let blocks = value as? [[String: Any]] {
            return blocks.compactMap { $0["text"] as? String }.joined()
        }
        return ""
    }

    /// Known binary block types of the three dialects. Adding a type is safe
    /// (fail-closed). A missing type lets an attachment vanish silently.
    static let binaryBlockTypes: Set<String> = [
        "image", "image_url", "input_image", "file", "input_file",
        "audio", "input_audio", "document", "video",
    ]

    /// Block types of the tool-use protocol. Planned but not carried yet —
    /// see docs/tool-use-plan.md. Until then they are rejected like binary
    /// blocks: `flattenContent` would silently drop a call or a result, and
    /// the model would answer a different conversation than the agent had.
    static let toolBlockTypes: Set<String> = [
        "tool_use", "tool_result", "server_tool_use",
    ]

    /// Whether a message takes part in the tool-use protocol: tool blocks in
    /// its content (Anthropic), or call fields on the message itself
    /// (OpenAI `tool_calls`/`function_call`, a result's `tool_call_id`).
    static func carriesToolContent(_ entry: [String: Any]) -> Bool {
        if entry["tool_calls"] != nil || entry["function_call"] != nil
            || entry["tool_call_id"] != nil {
            return true
        }
        guard let blocks = entry["content"] as? [[String: Any]] else { return false }
        return blocks.contains { block in
            if let type = block["type"] as? String, toolBlockTypes.contains(type) { return true }
            // The pairing key reveals a tool result even without a `type`.
            return block["tool_use_id"] != nil
        }
    }

    /// Whether the content carries binary blocks, which `flattenContent` would
    /// drop without a trace.
    ///
    /// Detection is by type or container key, not by a missing `text`: a block
    /// with both `text` and `image_url` would pass a "has no text" check, and
    /// the caller would get a response to a different request.
    static func carriesNonTextBlocks(_ value: Any?) -> Bool {
        guard let blocks = value as? [[String: Any]] else { return false }
        return blocks.contains { block in
            if let type = block["type"] as? String, binaryBlockTypes.contains(type) { return true }
            // Container keys reveal a binary block even without a known `type`.
            return block["image_url"] != nil || block["source"] != nil
                || block["input_image"] != nil || block["file"] != nil
                || block["audio"] != nil || block["data"] != nil
        }
    }

    static func messages(from raw: Any?) throws -> [ChatMessage] {
        guard let array = raw as? [[String: Any]] else { return [] }
        return try array.compactMap { entry in
            guard let roleRaw = entry["role"] as? String else { return nil }
            guard !carriesToolContent(entry) else {
                throw GatewayServerError.unsupported(
                    "tool calls and tool results are not supported yet; the gateway "
                    + "refuses to silently drop them (see docs/tool-use-plan.md)")
            }
            // Ollama attaches images to a message in an `images` array.
            let hasImages = (entry["images"] as? [Any])?.isEmpty == false
            guard !carriesNonTextBlocks(entry["content"]), !hasImages else {
                throw GatewayServerError.unsupported(
                    "this gateway forwards text only; it does not yet carry binary content "
                    + "blocks and refuses to silently drop them")
            }
            let role = ChatMessage.Role(rawValue: roleRaw) ?? .user
            return ChatMessage(role: role, content: flattenContent(entry["content"]))
        }
    }
}

// MARK: - OpenAI

public struct OpenAIAdapter: ProviderAdapter {
    public let kind = ProviderKind.openai
    public let inboundPath = "/v1/chat/completions"
    public let framing = StreamFraming.serverSentEvents

    public init() {}

    public func decodeRequest(_ data: Data) throws -> ChatRequest {
        let dict = try JSONHelper.object(data)
        try JSONHelper.rejectSemanticFields(
            dict, ["tools", "tool_choice", "functions", "function_call", "response_format"])
        guard let model = dict["model"] as? String else {
            throw GatewayServerError.malformedRequest("missing 'model'")
        }
        let messages = try JSONHelper.messages(from: dict["messages"])
        guard !messages.isEmpty else {
            throw GatewayServerError.malformedRequest("missing 'messages'")
        }
        return ChatRequest(model: model, messages: messages,
                           stream: dict["stream"] as? Bool ?? false,
                           temperature: dict["temperature"] as? Double,
                           maxTokens: dict["max_tokens"] as? Int)
    }

    public func encodeRequest(_ request: ChatRequest) throws -> Data {
        var dict: [String: Any] = [
            "model": request.model,
            "messages": request.messages.map { ["role": $0.role.rawValue, "content": $0.content] },
            "stream": request.stream,
        ]
        if let t = request.temperature { dict["temperature"] = t }
        if let m = request.maxTokens { dict["max_tokens"] = m }
        return try JSONHelper.data(dict)
    }

    public func upstreamURL(base: URL) -> URL {
        base.appendingPathComponent("v1/chat/completions")
    }

    public func authHeaders(apiKey: String?) -> [String: String] {
        guard let apiKey else { return [:] }
        return ["Authorization": "Bearer \(apiKey)"]
    }

    public func decodeResponse(_ data: Data) throws -> ChatResponse {
        let dict = try JSONHelper.object(data)
        let choices = dict["choices"] as? [[String: Any]] ?? []
        let message = choices.first?["message"] as? [String: Any]
        return ChatResponse(
            model: dict["model"] as? String ?? "",
            content: JSONHelper.flattenContent(message?["content"]),
            usage: (dict["usage"] as? [String: Any]).flatMap(TokenUsage.init(json:)),
            finishReason: choices.first?["finish_reason"] as? String)
    }

    public func encodeResponse(_ response: ChatResponse) throws -> Data {
        var dict: [String: Any] = [
            "id": "chatcmpl-gateway",
            "object": "chat.completion",
            "model": response.model,
            "choices": [[
                "index": 0,
                "message": ["role": "assistant", "content": response.content],
                "finish_reason": response.finishReason ?? "stop",
            ]],
        ]
        if let u = response.usage {
            dict["usage"] = [
                "prompt_tokens": u.promptTokens,
                "completion_tokens": u.completionTokens,
                "total_tokens": u.promptTokens + u.completionTokens,
            ]
        }
        return try JSONHelper.data(dict)
    }

    public func streamDelta(fromEventPayload payload: String) -> String? {
        guard payload != "[DONE]", let data = payload.data(using: .utf8),
              let dict = try? JSONHelper.object(data),
              let choices = dict["choices"] as? [[String: Any]],
              let delta = choices.first?["delta"] as? [String: Any] else { return nil }
        let text = JSONHelper.flattenContent(delta["content"])
        return text.isEmpty ? nil : text
    }

    public func encodeStreamDelta(_ text: String, model: String) -> String {
        JSONHelper.compactJSONLine([
            "id": "chatcmpl-gateway",
            "object": "chat.completion.chunk",
            "model": model,
            "choices": [["index": 0, "delta": ["content": text]]],
        ])
    }

    public func streamTerminator(model: String) -> String? { "[DONE]" }

    /// OpenAI attaches usage to the last chunk (only with
    /// `stream_options.include_usage`), whose `choices` are then empty.
    public func streamUsage(fromEventPayload payload: String) -> TokenUsage? {
        guard payload != "[DONE]", let data = payload.data(using: .utf8),
              let dict = try? JSONHelper.object(data),
              let usage = dict["usage"] as? [String: Any] else { return nil }
        return TokenUsage(json: usage)
    }

    public func encodeStreamError(_ message: String) -> String {
        JSONHelper.compactJSONLine(["error": ["message": message, "type": "upstream_error"]])
    }
}

// MARK: - Anthropic

public struct AnthropicAdapter: ProviderAdapter {
    public let kind = ProviderKind.anthropic
    public let inboundPath = "/v1/messages"
    public let framing = StreamFraming.serverSentEvents

    /// Anthropic requires `max_tokens`. Used if the request sets none.
    public let defaultMaxTokens: Int

    public init(defaultMaxTokens: Int = 4096) {
        self.defaultMaxTokens = defaultMaxTokens
    }

    public func decodeRequest(_ data: Data) throws -> ChatRequest {
        let dict = try JSONHelper.object(data)
        try JSONHelper.rejectSemanticFields(dict, ["tools", "tool_choice"])
        guard let model = dict["model"] as? String else {
            throw GatewayServerError.malformedRequest("missing 'model'")
        }
        var messages: [ChatMessage] = []
        // Anthropic sends the system prompt separately. It becomes the first
        // message so that the firewall sees it.
        let system = JSONHelper.flattenContent(dict["system"])
        if !system.isEmpty { messages.append(ChatMessage(role: .system, content: system)) }
        messages += try JSONHelper.messages(from: dict["messages"])
        guard messages.contains(where: { $0.role != .system }) else {
            throw GatewayServerError.malformedRequest("missing 'messages'")
        }
        return ChatRequest(model: model, messages: messages,
                           stream: dict["stream"] as? Bool ?? false,
                           temperature: dict["temperature"] as? Double,
                           maxTokens: dict["max_tokens"] as? Int)
    }

    public func encodeRequest(_ request: ChatRequest) throws -> Data {
        let system = request.messages.filter { $0.role == .system }.map(\.content).joined(separator: "\n")
        let rest = request.messages.filter { $0.role != .system }
        var dict: [String: Any] = [
            "model": request.model,
            "max_tokens": request.maxTokens ?? defaultMaxTokens,
            "messages": rest.map { ["role": $0.role == .assistant ? "assistant" : "user",
                                    "content": $0.content] },
            "stream": request.stream,
        ]
        if !system.isEmpty { dict["system"] = system }
        if let t = request.temperature { dict["temperature"] = t }
        return try JSONHelper.data(dict)
    }

    public func upstreamURL(base: URL) -> URL {
        base.appendingPathComponent("v1/messages")
    }

    public func authHeaders(apiKey: String?) -> [String: String] {
        var headers = ["anthropic-version": "2023-06-01"]
        if let apiKey { headers["x-api-key"] = apiKey }
        return headers
    }

    public func decodeResponse(_ data: Data) throws -> ChatResponse {
        let dict = try JSONHelper.object(data)
        let usage = dict["usage"] as? [String: Any]
        return ChatResponse(
            model: dict["model"] as? String ?? "",
            content: JSONHelper.flattenContent(dict["content"]),
            usage: usage.map {
                TokenUsage(promptTokens: $0["input_tokens"] as? Int ?? 0,
                           completionTokens: $0["output_tokens"] as? Int ?? 0)
            },
            finishReason: dict["stop_reason"] as? String)
    }

    public func encodeResponse(_ response: ChatResponse) throws -> Data {
        var dict: [String: Any] = [
            "id": "msg_gateway",
            "type": "message",
            "role": "assistant",
            "model": response.model,
            "content": [["type": "text", "text": response.content]],
            "stop_reason": response.finishReason ?? "end_turn",
        ]
        if let u = response.usage {
            dict["usage"] = ["input_tokens": u.promptTokens, "output_tokens": u.completionTokens]
        }
        return try JSONHelper.data(dict)
    }

    public func streamDelta(fromEventPayload payload: String) -> String? {
        guard let data = payload.data(using: .utf8),
              let dict = try? JSONHelper.object(data),
              dict["type"] as? String == "content_block_delta",
              let delta = dict["delta"] as? [String: Any],
              let text = delta["text"] as? String, !text.isEmpty else { return nil }
        return text
    }

    public func encodeStreamDelta(_ text: String, model: String) -> String {
        JSONHelper.compactJSONLine([
            "type": "content_block_delta",
            "index": 0,
            "delta": ["type": "text_delta", "text": text],
        ])
    }

    public func streamTerminator(model: String) -> String? {
        JSONHelper.compactJSONLine(["type": "message_stop"])
    }

    /// Anthropic reports input tokens in `message_start` and output tokens in
    /// the final `message_delta`. Both are partial reports.
    public func streamUsage(fromEventPayload payload: String) -> TokenUsage? {
        guard let data = payload.data(using: .utf8),
              let dict = try? JSONHelper.object(data) else { return nil }
        let reported: [String: Any]?
        switch dict["type"] as? String {
        case "message_start":
            reported = (dict["message"] as? [String: Any])?["usage"] as? [String: Any]
        case "message_delta":
            reported = dict["usage"] as? [String: Any]
        default:
            reported = nil
        }
        guard let usage = reported else { return nil }
        return TokenUsage(promptTokens: usage["input_tokens"] as? Int ?? 0,
                          completionTokens: usage["output_tokens"] as? Int ?? 0)
    }

    public func encodeStreamError(_ message: String) -> String {
        JSONHelper.compactJSONLine([
            "type": "error",
            "error": ["type": "api_error", "message": message],
        ])
    }
}

// MARK: - Ollama

public struct OllamaAdapter: ProviderAdapter {
    public let kind = ProviderKind.ollama
    public let inboundPath = "/api/chat"
    /// Ollama sends newline-delimited JSON, not SSE.
    public let framing = StreamFraming.newlineDelimitedJSON

    public init() {}

    public func decodeRequest(_ data: Data) throws -> ChatRequest {
        let dict = try JSONHelper.object(data)
        try JSONHelper.rejectSemanticFields(dict, ["tools", "format"])
        guard let model = dict["model"] as? String else {
            throw GatewayServerError.malformedRequest("missing 'model'")
        }
        let messages = try JSONHelper.messages(from: dict["messages"])
        guard !messages.isEmpty else {
            throw GatewayServerError.malformedRequest("missing 'messages'")
        }
        let options = dict["options"] as? [String: Any]
        return ChatRequest(model: model, messages: messages,
                           // Ollama streams by default.
                           stream: dict["stream"] as? Bool ?? true,
                           temperature: options?["temperature"] as? Double,
                           maxTokens: options?["num_predict"] as? Int)
    }

    public func encodeRequest(_ request: ChatRequest) throws -> Data {
        var dict: [String: Any] = [
            "model": request.model,
            "messages": request.messages.map { ["role": $0.role.rawValue, "content": $0.content] },
            "stream": request.stream,
        ]
        var options: [String: Any] = [:]
        if let t = request.temperature { options["temperature"] = t }
        if let m = request.maxTokens { options["num_predict"] = m }
        if !options.isEmpty { dict["options"] = options }
        return try JSONHelper.data(dict)
    }

    public func upstreamURL(base: URL) -> URL {
        base.appendingPathComponent("api/chat")
    }

    /// A local Ollama needs no key. A configured key (Ollama behind a proxy) is
    /// sent as a bearer token.
    public func authHeaders(apiKey: String?) -> [String: String] {
        guard let apiKey else { return [:] }
        return ["Authorization": "Bearer \(apiKey)"]
    }

    public func decodeResponse(_ data: Data) throws -> ChatResponse {
        let dict = try JSONHelper.object(data)
        let message = dict["message"] as? [String: Any]
        let prompt = dict["prompt_eval_count"] as? Int
        let completion = dict["eval_count"] as? Int
        return ChatResponse(
            model: dict["model"] as? String ?? "",
            content: JSONHelper.flattenContent(message?["content"]),
            usage: (prompt != nil || completion != nil)
                ? TokenUsage(promptTokens: prompt ?? 0, completionTokens: completion ?? 0)
                : nil,
            finishReason: dict["done_reason"] as? String)
    }

    public func encodeResponse(_ response: ChatResponse) throws -> Data {
        var dict: [String: Any] = [
            "model": response.model,
            "message": ["role": "assistant", "content": response.content],
            "done": true,
        ]
        if let u = response.usage {
            dict["prompt_eval_count"] = u.promptTokens
            dict["eval_count"] = u.completionTokens
        }
        return try JSONHelper.data(dict)
    }

    public func streamDelta(fromEventPayload payload: String) -> String? {
        guard let data = payload.data(using: .utf8),
              let dict = try? JSONHelper.object(data),
              let message = dict["message"] as? [String: Any] else { return nil }
        let text = JSONHelper.flattenContent(message["content"])
        return text.isEmpty ? nil : text
    }

    public func encodeStreamDelta(_ text: String, model: String) -> String {
        JSONHelper.compactJSONLine([
            "model": model,
            "message": ["role": "assistant", "content": text],
            "done": false,
        ])
    }

    public func streamTerminator(model: String) -> String? {
        JSONHelper.compactJSONLine(["model": model, "done": true])
    }

    /// Ollama reports usage in the final object (`done: true`).
    public func streamUsage(fromEventPayload payload: String) -> TokenUsage? {
        guard let data = payload.data(using: .utf8),
              let dict = try? JSONHelper.object(data),
              dict["done"] as? Bool == true else { return nil }
        let prompt = dict["prompt_eval_count"] as? Int
        let completion = dict["eval_count"] as? Int
        guard prompt != nil || completion != nil else { return nil }
        return TokenUsage(promptTokens: prompt ?? 0, completionTokens: completion ?? 0)
    }

    public func encodeStreamError(_ message: String) -> String {
        JSONHelper.compactJSONLine(["error": message, "done": true])
    }
}

// MARK: - Registry

public enum Providers {
    public static let all: [ProviderAdapter] = [
        OpenAIAdapter(), AnthropicAdapter(), OllamaAdapter(),
    ]

    public static func adapter(for kind: ProviderKind) -> ProviderAdapter {
        switch kind {
        case .openai: return OpenAIAdapter()
        case .anthropic: return AnthropicAdapter()
        case .ollama: return OllamaAdapter()
        }
    }

    /// The adapter that serves an inbound route.
    public static func adapter(forPath path: String) -> ProviderAdapter? {
        all.first { $0.inboundPath == path }
    }
}
