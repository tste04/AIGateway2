// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Token usage
//
// Defined in the core so that the provider adapters that produce the numbers
// and the cost accounting that consumes them share one type, without the core
// depending on the transport.

/// Token usage reported for one request.
///
/// Both values are what the provider reported. Usage is never estimated: an
/// invented number in a cost report is worse than a missing one.
public struct TokenUsage: Sendable, Codable, Equatable {
    public var promptTokens: Int
    public var completionTokens: Int

    public init(promptTokens: Int, completionTokens: Int) {
        self.promptTokens = promptTokens
        self.completionTokens = completionTokens
    }

    public var totalTokens: Int { promptTokens + completionTokens }

    /// Reads a `usage` object in the common prompt/completion format
    /// (snake_case or camelCase). Returns `nil` if neither field is present.
    ///
    /// Shared by the OpenAI response, the OpenAI stream and the stage
    /// interface. Dialects with their own field names (Anthropic:
    /// `input_tokens`/`output_tokens`) parse them themselves.
    public init?(json: [String: Any]) {
        let prompt = json["prompt_tokens"] as? Int ?? json["promptTokens"] as? Int
        let completion = json["completion_tokens"] as? Int ?? json["completionTokens"] as? Int
        guard prompt != nil || completion != nil else { return nil }
        self.init(promptTokens: prompt ?? 0, completionTokens: completion ?? 0)
    }

    /// Combines two partial reports.
    ///
    /// Some dialects report input and output usage in different stream events
    /// (Anthropic: `message_start` and `message_delta`). The counters only
    /// grow, so the field-wise maximum is independent of event order and no
    /// partial report erases another's number.
    public func merging(_ other: TokenUsage) -> TokenUsage {
        TokenUsage(promptTokens: max(promptTokens, other.promptTokens),
                   completionTokens: max(completionTokens, other.completionTokens))
    }
}
