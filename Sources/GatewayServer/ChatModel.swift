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

    public init(role: Role, content: String) {
        self.role = role
        self.content = content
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
    /// Filled by library callers only, which enables the malware stage. The
    /// HTTP adapters reject requests with binary content blocks instead of
    /// filling this field or dropping the blocks silently.
    public var attachments: [Attachment]

    public init(model: String, messages: [ChatMessage], stream: Bool = false,
                temperature: Double? = nil, maxTokens: Int? = nil,
                attachments: [Attachment] = []) {
        self.model = model
        self.messages = messages
        self.stream = stream
        self.temperature = temperature
        self.maxTokens = maxTokens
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
    public func mappingContents(_ transform: (String) -> String) -> ChatRequest {
        var copy = self
        copy.messages = messages.map { ChatMessage(role: $0.role, content: transform($0.content)) }
        return copy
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
