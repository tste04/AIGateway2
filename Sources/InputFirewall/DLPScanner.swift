// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - DLP (Data Loss Prevention)
//
// Each rule carries an action: allow, redact, or block. `redact` removes the
// match and forwards the rest, so a rule can protect without rejecting the
// whole request. Unlike PII masking, redaction is one-way: DLP covers content
// that must not leave the organization, so nothing is restored on the response
// path.
//
// Provenance does not weight the score (multiplier 1.0): a trade secret needs
// the same protection in a system message as in tool output.

/// What happens on a match.
public enum DLPAction: String, Sendable, Codable, CaseIterable {
    /// Records a finding in the audit and changes nothing. Use it to observe
    /// a rule before enforcing it.
    case allow
    /// Removes the match and forwards the request. Irreversible.
    case redact
    /// Rejects the request.
    case block
}

/// A DLP rule: a pattern plus an action.
///
/// `@unchecked Sendable`: `NSRegularExpression` is immutable and thread-safe.
public struct DLPRule: @unchecked Sendable {
    public let id: RuleID
    public let action: DLPAction
    public let severity: Severity
    public let message: String
    /// Replacement text for a `redact` match.
    public let replacement: String

    private let regex: NSRegularExpression

    public init?(id: RuleID,
                 action: DLPAction,
                 severity: Severity = .high,
                 message: String,
                 pattern: String,
                 replacement: String = "[REDACTED]",
                 caseSensitive: Bool = false) {
        var options: NSRegularExpression.Options = [.dotMatchesLineSeparators]
        if !caseSensitive { options.insert(.caseInsensitive) }
        guard let regex = try? NSRegularExpression(pattern: pattern, options: options) else {
            return nil
        }
        self.regex = regex
        self.id = id
        self.action = action
        self.severity = severity
        self.message = message
        self.replacement = replacement
    }

    func occurrences(in text: String) -> Int {
        regex.numberOfMatches(in: text, range: NSRange(text.startIndex..., in: text))
    }

    /// Replaces all matches. `escapedTemplate` keeps a `$` in the replacement
    /// from being read as a group reference.
    func redacting(_ text: String) -> String {
        regex.stringByReplacingMatches(
            in: text, range: NSRange(text.startIndex..., in: text),
            withTemplate: NSRegularExpression.escapedTemplate(for: replacement))
    }
}

public struct DLPScanner: ContentScanner {

    public let stageName: String

    private let rules: [DLPRule]

    /// - Parameters:
    ///   - rules: Defaults to the built-in catalog, which is small on purpose:
    ///     real DLP rules are organization-specific configuration.
    ///   - stageName: Name under which the scanner appears in stage timings.
    public init(rules: [DLPRule] = DLPScanner.defaultRules, stageName: String = "dlp") {
        self.rules = rules
        self.stageName = stageName
    }

    public func scan(_ content: String, trust: SourceTrust) -> ScanResult {
        var findings: [Finding] = []
        var raw = 0.0
        var text = content
        var redacted = false

        for rule in rules {
            let hits = rule.occurrences(in: text)
            guard hits > 0 else { continue }

            switch rule.action {
            case .allow:
                break
            case .redact:
                text = rule.redacting(text)
                redacted = true
            case .block:
                // Weight 1.0: a block rule is an operator decision, not a risk
                // contribution weighed against other findings.
                raw += 1.0
            }

            findings.append(Finding(
                ruleID: rule.id,
                category: .dlp,
                severity: rule.severity,
                // `allow` only observes and `redact` has already removed the
                // match, so neither adds to the risk score.
                weight: rule.action == .block ? 1.0 : 0,
                message: "dlp \(rule.action.rawValue): \(rule.message)",
                occurrences: hits))
        }

        return ScanResult(
            findings: findings,
            content: text,
            rawScore: raw,
            // Neutral: provenance does not weight DLP (see file header).
            trustMultiplier: 1.0,
            wasModified: redacted)
    }

    // MARK: - Catalog

    /// Classification markers and internal addresses.
    ///
    /// Classification markers (DLP-001/002) default to `allow`: the marker is
    /// not the secret, the document is. Redacting it would remove the one word
    /// that flags the document and still forward the content; blocking would
    /// reject harmless sentences that contain `vertraulich` or "confidential".
    ///
    /// Internal addresses (DLP-003) are redacted because the match itself is the
    /// leak: a hostname reveals internal topology.
    public static let policyRules: [DLPRule] = [
        DLPRule(id: "DLP-001", action: .allow, severity: .high,
                message: "classification marker (de)",
                pattern: #"\b(streng\s+geheim|vertraulich|nur\s+f(ue|ü)r\s+den\s+internen\s+gebrauch|"#
                    + #"betriebsgeheimnis|verschlusssache)\b"#),
        DLPRule(id: "DLP-002", action: .allow, severity: .high,
                message: "classification marker (en)",
                pattern: #"\b(strictly\s+confidential|confidential|internal\s+use\s+only|"#
                    + #"trade\s+secret|proprietary\s+and\s+confidential)\b"#),
        DLPRule(id: "DLP-003", action: .redact, severity: .medium,
                message: "internal URL or host",
                pattern: #"\bhttps?://[A-Za-z0-9.-]*\.(intern|internal|local|lan|corp)\b[^\s]*"#,
                replacement: "[INTERNAL-URL]"),
    ].compactMap { $0 }

    /// The complete built-in catalog: `policyRules` plus the credential
    /// formats (DLP-010 and up).
    public static let defaultRules: [DLPRule] = policyRules + defaultSecretDLPRules

    /// The scanner of the secret-redaction stage: credential formats only.
    ///
    /// The pipeline runs it before PII masking. Both stages rewrite text, and
    /// a credential that the PII stage has partly replaced no longer matches
    /// its pattern.
    public static let secrets = DLPScanner(rules: defaultSecretDLPRules, stageName: "secrets")
}
