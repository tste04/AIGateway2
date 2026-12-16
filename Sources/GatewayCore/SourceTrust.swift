// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Provenance
//
// The same text is harmless in the user's own note and an attack in a
// third-party email, so the origin is a multiplier on the risk.
//
// An unknown source counts as `untrusted`, not `neutral`. Otherwise every
// uncataloged source type would be weighted more leniently, and that is where
// third-party content enters.

/// Trust level of a content source.
public enum SourceTrust: String, Sendable, Codable, CaseIterable {
    /// Created by the user (note, dictation).
    case trusted
    /// Origin known, neither the user's own nor clearly external.
    case neutral
    /// Externally controlled (web, mail, tool output, retrieval).
    case untrusted

    /// Multiplier applied to the summed risk score.
    public var riskMultiplier: Double {
        switch self {
        case .trusted: return 0.55
        case .neutral: return 1.0
        case .untrusted: return 1.35
        }
    }
}

/// Maps a source type string to a trust level. The lists are configurable
/// because every organization has its own connectors; a type in neither list
/// resolves to `unknownTrust`.
public struct SourceTrustResolver: Sendable {
    public let trustedTypes: Set<String>
    public let untrustedTypes: Set<String>
    /// Defaults to `.untrusted`, see the file header.
    public let unknownTrust: SourceTrust

    public static let defaultTrusted: Set<String> = [
        "note", "manual", "transcript", "user", "journal",
    ]

    public static let defaultUntrusted: Set<String> = [
        "web", "email", "tool", "tool_output", "external", "import",
        "rss", "webhook", "attachment", "clipboard",
        // Retrieval sources: third-party content that enters the prompt.
        "rag", "rag_chunk", "retrieval", "confluence", "sharepoint",
        "jira", "gitlab", "github", "wiki", "crawl",
    ]

    public init(
        trustedTypes: Set<String> = SourceTrustResolver.defaultTrusted,
        untrustedTypes: Set<String> = SourceTrustResolver.defaultUntrusted,
        unknownTrust: SourceTrust = .untrusted
    ) {
        self.trustedTypes = trustedTypes
        self.untrustedTypes = untrustedTypes
        self.unknownTrust = unknownTrust
    }

    public func trust(for sourceType: String, isUserCreated: Bool = false) -> SourceTrust {
        if isUserCreated { return .trusted }
        let key = sourceType.lowercased()
        if trustedTypes.contains(key) { return .trusted }
        if untrustedTypes.contains(key) { return .untrusted }
        return unknownTrust
    }
}
