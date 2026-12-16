// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - PII stage of the input firewall
//
// The gateway runs a masking round trip: original values are masked on the
// request path and restored on the response path. The provider only ever sees
// placeholders, the user only ever sees the real data.
//
// The stage runs after the injection scan and before the cache key is built.
// The cache key must not contain original values, and after masking, requests
// that differ only in names become identical, which also raises the hit rate.

/// The mapping for restoring one request.
///
/// Bound to the request instead of read from the vault: the response is
/// restored with exactly the mapping that masked the prompt, independent of
/// concurrent vault changes and safe across tenants.
public struct MaskingSession: Sendable, Codable, Equatable {
    /// Replacement form (token or alias) to original value.
    public let mapping: [String: String]

    public init(mapping: [String: String]) { self.mapping = mapping }

    public static let empty = MaskingSession(mapping: [:])

    public var isEmpty: Bool { mapping.isEmpty }

    /// Restores original values in a model response.
    ///
    /// Longest replacement form first, otherwise a shorter form splits a longer
    /// one (alias names can be prefixes of each other).
    public func unmask(_ text: String) -> String {
        guard !mapping.isEmpty, !text.isEmpty else { return text }
        var out = text
        for key in mapping.keys.sorted(by: { $0.count > $1.count }) {
            guard let value = mapping[key] else { continue }
            out = out.replacingOccurrences(of: key, with: value)
        }
        return out
    }
}

/// Result of the request path: what is forwarded and how to restore it.
public struct PIIOutcome: Sendable {
    public let scan: ScanResult
    public let session: MaskingSession
    /// Ratio of tokens to whitespace-separated words after masking.
    public let density: Double

    /// The masked content, which is what may reach the provider.
    public var maskedContent: String { scan.content }
}

public actor PIIGate: ContentScanner {

    /// Rule ID of the density guard.
    public static let ruleDensityExceeded: RuleID = "PII-900"

    public nonisolated let stageName = "pii"

    private let pseudonymizer: Pseudonymizer

    public init(pseudonymizer: Pseudonymizer) {
        self.pseudonymizer = pseudonymizer
    }

    /// Convenience initializer: builds vault and gate from a policy.
    /// `baseDirectory == nil` means in-memory only (stateless nodes).
    public init(policy: PseudonymizationPolicy, baseDirectory: URL?, partition: String = "default") {
        let url = baseDirectory.map { PseudonymVault.url(baseDirectory: $0, partition: partition) }
        self.pseudonymizer = Pseudonymizer(vault: PseudonymVault(fileURL: url), policy: policy)
    }

    // MARK: - Request path

    /// Masks the content and returns the session for restoring the response.
    /// Use this on the request path; `scan(_:trust:)` discards the session and
    /// only fits where no response comes back.
    ///
    /// - Parameter sparingQuery: The user's question. With `keepQueriedEntity`,
    ///   people named in it stay in cleartext; the recipient knows them anyway.
    public func mask(_ content: String, sparingQuery: String? = nil) async -> PIIOutcome {
        let policy = pseudonymizer.policy
        guard policy.enabled else {
            return PIIOutcome(scan: .clean(content), session: .empty, density: 0)
        }

        let outcome = await pseudonymizer.mask(content, sparingQuery: sparingQuery)
        var findings: [Finding] = []
        var raw = 0.0

        // A PII hit is not a violation: masking resolves it. Weight 0 records the
        // finding in the audit without blocking.
        for (category, count) in outcome.counts.sorted(by: { $0.key.rawValue < $1.key.rawValue }) {
            findings.append(Finding(
                ruleID: category.ruleID,
                category: .pii,
                severity: category.severity,
                weight: 0,
                message: "pii: masked \(category.rawValue)",
                occurrences: count))
        }

        // Density guard: heavily masked text yields poor answers. Only `abstain`
        // blocks; `warn` records the finding without consequences.
        if outcome.density > policy.effectiveMaxDensity {
            let blocks = policy.densityAction == .abstain
            if blocks { raw += 1.0 }
            findings.append(Finding(
                ruleID: Self.ruleDensityExceeded,
                category: .pii,
                severity: blocks ? .high : .low,
                weight: blocks ? 1.0 : 0,
                message: "pii: token density \(String(format: "%.2f", outcome.density)) exceeds limit (action: \(policy.densityAction.rawValue))",
                occurrences: 1))
        }

        let scan = ScanResult(
            findings: findings,
            content: outcome.content,
            rawScore: raw,
            // Provenance does not weight PII: an IBAN in the user's own notes needs
            // the same protection as one in third-party mail.
            trustMultiplier: 1.0,
            wasModified: outcome.content != content)

        return PIIOutcome(scan: scan, session: MaskingSession(mapping: outcome.mapping),
                          density: outcome.density)
    }

    // MARK: - ContentScanner

    /// Conformance for the generic pipeline. Discards the session, so use
    /// `mask(_:sparingQuery:)` on the request path; otherwise the response
    /// cannot be restored.
    public func scan(_ content: String, trust: SourceTrust) async -> ScanResult {
        await mask(content).scan
    }

    // MARK: - Operations

    /// Restores from the vault's mappings (CLI and reports). On the response
    /// path prefer `MaskingSession.unmask`.
    public func restore(_ text: String) async -> String {
        await pseudonymizer.restore(text)
    }

    public func mappings() async -> [(token: String, value: String, category: String)] {
        await pseudonymizer.mappings()
    }
}
