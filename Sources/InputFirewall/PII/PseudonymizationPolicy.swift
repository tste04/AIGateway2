// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Pseudonymization rules
//
// Protection and answer quality trade off against each other, so the gate is
// configurable per category and measures quality through the density guard.

/// Detection categories with their token prefixes.
public enum PseudonymCategory: String, CaseIterable, Sendable, Codable {
    case person, mail, tel, iban, adresse, ort
    /// User-curated denylist terms (code names, client matters). Always replaced.
    case custom = "begriff"

    var tokenPrefix: String {
        switch self {
        case .person: return "Person"
        case .mail: return "Mail"
        case .tel: return "Tel"
        case .iban: return "IBAN"
        case .adresse: return "Adresse"
        case .ort: return "Ort"
        case .custom: return "Begriff"
        }
    }

    /// Stable rule ID for audit and suppression.
    public var ruleID: RuleID {
        switch self {
        case .person: return "PII-001"
        case .mail: return "PII-002"
        case .tel: return "PII-003"
        case .iban: return "PII-004"
        case .adresse: return "PII-005"
        case .ort: return "PII-006"
        case .custom: return "PII-007"
        }
    }

    public var severity: Severity {
        switch self {
        case .person, .iban, .custom: return .high
        case .mail, .tel, .adresse: return .medium
        case .ort: return .low
        }
    }
}

/// Configurable pseudonymization rules.
public struct PseudonymizationPolicy: Codable, Sendable, Equatable {
    /// Off by default (opt-in, like every exposure decision).
    public var enabled: Bool
    /// Categories that are not replaced (same as mode "off").
    public var disabledCategories: [String]?
    /// Preset: "minimal" (mail, tel, iban only), "standard" (everything, the
    /// default), or "streng" (strict: also all capitalized name chains, privacy
    /// over precision; the density guard reports the cost).
    public var profile: String?
    /// Per-category mode: "off", "token", or "alias". Only `person` supports
    /// alias; other categories treat it as token. Overrides the profile.
    public var categoryModes: [String: String]?
    /// Never replaced (exact value, case-insensitive), e.g. "Amtsgericht Koeln".
    public var allowlist: [String]?
    /// Always replaced, even without a heuristic match (code names, client matters).
    public var denylist: [String]?
    /// People named in the request itself stay in cleartext (default on).
    public var keepQueriedEntity: Bool?
    /// Density threshold: tokens per word above which a text counts as
    /// semantically hollowed out (default 0.35).
    public var maxTokenDensity: Double?
    /// Reaction when the density threshold is exceeded: "warn" (finding only,
    /// default) or "abstain" (blocks).
    public var onDensityExceeded: String?

    public init(enabled: Bool = false, disabledCategories: [String]? = nil,
                profile: String? = nil, categoryModes: [String: String]? = nil,
                allowlist: [String]? = nil, denylist: [String]? = nil,
                keepQueriedEntity: Bool? = nil, maxTokenDensity: Double? = nil,
                onDensityExceeded: String? = nil) {
        self.enabled = enabled
        self.disabledCategories = disabledCategories
        self.profile = profile
        self.categoryModes = categoryModes
        self.allowlist = allowlist
        self.denylist = denylist
        self.keepQueriedEntity = keepQueriedEntity
        self.maxTokenDensity = maxTokenDensity
        self.onDensityExceeded = onDensityExceeded
    }

    public static let standard = PseudonymizationPolicy()
    /// Sensible default for the gateway: enabled, standard profile.
    public static let gatewayDefault = PseudonymizationPolicy(enabled: true, profile: "standard")

    // MARK: Resolution

    public enum Mode: String, Sendable { case off, token, alias }
    /// `warn` only records a finding, `abstain` blocks the request.
    public enum DensityAction: String, Sendable { case warn, abstain }

    /// Effective mode of a category. Precedence: explicit per-category mode,
    /// disabled categories, denylist special case, profile.
    public func mode(for category: PseudonymCategory) -> Mode {
        if let raw = categoryModes?[category.rawValue], let m = Mode(rawValue: raw) { return m }
        if let disabled = disabledCategories,
           disabled.contains(where: { $0.lowercased() == category.rawValue }) { return .off }
        // Denylist terms are explicit user intent and apply in every profile.
        if category == .custom { return .token }
        switch profile?.lowercased() {
        case "minimal":
            return [.mail, .tel, .iban].contains(category) ? .token : .off
        default:
            return .token   // "standard", "streng", nil: replace everything
        }
    }

    /// "streng": also detect generic name chains without lexicon or honorific.
    public var strictNameChains: Bool { profile?.lowercased() == "streng" }

    public var effectiveKeepQueriedEntity: Bool { keepQueriedEntity ?? true }
    public var effectiveMaxDensity: Double { maxTokenDensity ?? 0.35 }
    public var densityAction: DensityAction {
        DensityAction(rawValue: onDensityExceeded?.lowercased() ?? "") ?? .warn
    }
}
