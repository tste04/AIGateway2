// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Stable rule identity
//
// A rule ID never changes. Message texts are for display and may be reworded;
// suppressions, SIEM rules and dashboards bind to the ID only.

/// Stable identifier of a detection rule, for example `INJ-001`.
/// Serialized as a bare string (`"INJ-001"`), not as an object.
public struct RuleID: Hashable, Sendable, Codable, CustomStringConvertible, ExpressibleByStringLiteral {
    public let rawValue: String

    public init(_ rawValue: String) { self.rawValue = rawValue }
    public init(stringLiteral value: String) { self.rawValue = value }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        self.rawValue = try container.decode(String.self)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(rawValue)
    }

    public var description: String { rawValue }
}

/// Category of a finding.
public enum FindingCategory: String, Sendable, Codable, CaseIterable {
    /// Prompt injection or instruction override.
    case injection
    /// Recognized credential formats (keys, tokens).
    case secret
    /// Personal data.
    case pii
    /// Violation of a data loss prevention policy.
    case dlp
    /// Suspected malicious code in attachments.
    case malware
    /// Structural anomaly (size, entropy, repetition).
    case anomaly
    /// The content was sanitized (invisible or control characters removed).
    case sanitization
}

/// Severity of a finding, independent of its numeric risk contribution.
public enum Severity: String, Sendable, Codable, CaseIterable, Comparable {
    case info
    case low
    case medium
    case high
    case critical

    private var rank: Int {
        switch self {
        case .info: return 0
        case .low: return 1
        case .medium: return 2
        case .high: return 3
        case .critical: return 4
        }
    }

    public static func < (lhs: Severity, rhs: Severity) -> Bool { lhs.rank < rhs.rank }
}
