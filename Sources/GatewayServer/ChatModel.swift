// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Canonical model
//
// One internal form for all provider dialects. Adapters translate at the edges,
// so the firewall stages never parse provider JSON.

public struct ChatMessage: Sendable, Codable, Equatable {
    public enum Role: String, Sendable, Codable {
        case system, user, assistant, tool
    }

    public var role: Role
    public var content: String
    /// Calls the model makes in an assistant message. `nil` on every other
    /// role, and on wire traffic until the adapters carry tool blocks
    /// (docs/tool-use-plan.md, phases 3 and 6).
    public var toolCalls: [ToolCall]?
    /// On a tool-role message: the id of the call this message answers.
    public var toolCallID: String?

    public init(role: Role, content: String,
                toolCalls: [ToolCall]? = nil, toolCallID: String? = nil) {
        self.role = role
        self.content = content
        self.toolCalls = toolCalls
        self.toolCallID = toolCallID
    }
}

/// A tool the client offers the model. The parameter schema is carried as
/// raw JSON text, verbatim: the gateway checks content, not types, and
/// re-encoding an arbitrary schema could silently alter it.
public struct ToolDefinition: Sendable, Codable, Equatable {
    public var name: String
    public var description: String
    public var schemaJSON: String

    public init(name: String, description: String = "", schemaJSON: String = "{}") {
        self.name = name
        self.description = description
        self.schemaJSON = schemaJSON
    }
}

/// One call the model makes: which tool, with which arguments. Arguments are
/// raw JSON text, carried verbatim for the same reason as the schema.
public struct ToolCall: Sendable, Codable, Equatable {
    public var id: String
    public var name: String
    public var argumentsJSON: String

    public init(id: String, name: String, argumentsJSON: String = "{}") {
        self.id = id
        self.name = name
        self.argumentsJSON = argumentsJSON
    }
}

/// A binary attachment, the input of the malware stage. `mediaType` and `name`
/// are caller claims: never trusted, only checked against the actual content.
public struct Attachment: Sendable, Codable, Equatable {
    public var name: String?
    public var mediaType: String?
    public var bytes: Data

    public init(name: String? = nil, mediaType: String? = nil, bytes: Data) {
        self.name = name
        self.mediaType = mediaType
        self.bytes = bytes
    }
}

public struct ChatRequest: Sendable, Codable, Equatable {
    public var model: String
    public var messages: [ChatMessage]
    public var stream: Bool
    public var temperature: Double?
    public var maxTokens: Int?
    /// Tools the client offers the model. `nil` on wire traffic until the
    /// adapters carry the tool protocol (docs/tool-use-plan.md).
    public var tools: [ToolDefinition]?
    /// Filled by library callers only, which enables the malware stage. The
    /// HTTP adapters reject requests with binary content blocks instead of
    /// filling this field or dropping the blocks silently.
    public var attachments: [Attachment]

    public init(model: String, messages: [ChatMessage], stream: Bool = false,
                temperature: Double? = nil, maxTokens: Int? = nil,
                tools: [ToolDefinition]? = nil,
                attachments: [Attachment] = []) {
        self.model = model
        self.messages = messages
        self.stream = stream
        self.temperature = temperature
        self.maxTokens = maxTokens
        self.tools = tools
        self.attachments = attachments
    }

    /// The text the firewall scans: everything a model could read as an
    /// instruction, including system messages, the prime injection target.
    public var scannableText: String {
        messages.map(\.content).joined(separator: "\n")
    }

    /// The last user message, for library callers of `PIIGate` that pass it as
    /// `sparingQuery`. The pipeline masks without sparing (see `GatewayPipeline`).
    public var lastUserMessage: String? {
        messages.last { $0.role == .user }?.content
    }

    /// Applies `transform` to the content of every message (used for masking).
    /// Copies and mutates rather than rebuilding, so fields beyond content —
    /// tool calls, pairing ids — survive the rewrite.
    public func mappingContents(_ transform: (String) -> String) -> ChatRequest {
        var copy = self
        copy.messages = messages.map { message in
            var rewritten = message
            rewritten.content = transform(message.content)
            return rewritten
        }
        return copy
    }

    /// Bytes the tool protocol adds to the scanned surface: definitions and
    /// call arguments. The size guard counts them next to text and
    /// attachments — a guard that cannot see them can be flooded through them.
    public var toolBytes: Int {
        let definitionBytes = (tools ?? []).reduce(0) {
            $0 + $1.name.utf8.count + $1.description.utf8.count + $1.schemaJSON.utf8.count
        }
        let argumentBytes = messages.reduce(0) { sum, message in
            sum + (message.toolCalls ?? []).reduce(0) {
                $0 + $1.name.utf8.count + $1.argumentsJSON.utf8.count
            }
        }
        return definitionBytes + argumentBytes
    }
}

public struct ChatResponse: Sendable, Codable, Equatable {
    public var model: String
    public var content: String
    public var usage: TokenUsage?
    public var finishReason: String?

    public init(model: String, content: String, usage: TokenUsage? = nil,
                finishReason: String? = nil) {
        self.model = model
        self.content = content
        self.usage = usage
        self.finishReason = finishReason
    }
}

public enum GatewayServerError: Error, Sendable, Equatable {
    case malformedRequest(String)
    case upstream(status: Int, body: String)
    case unsupported(String)
}

extension GatewayServerError: CustomStringConvertible {
    /// The text sent to clients in a 400 response and written to the log.
    public var description: String {
        switch self {
        case .malformedRequest(let detail): return "malformed request: \(detail)"
        case .upstream(let status, let body): return "upstream returned status \(status): \(body)"
        case .unsupported(let detail): return detail
        }
    }
}
