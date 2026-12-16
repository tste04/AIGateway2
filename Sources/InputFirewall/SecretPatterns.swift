// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Secret formats, single source
//
// The injection stage scores a secret (audit entry, risk contribution) and the
// secret-redaction stage removes it. Both read their patterns from here so
// they cannot drift apart.
//
// Redaction is needed because a single secret in a user message scores below
// the block threshold: it would otherwise reach the provider verbatim and,
// through the cache key derived from the forwarded text, the cache index.

/// A credential format with its two rule IDs.
public struct SecretPattern: Sendable {
    /// ID of the injection rule (detection and scoring). Stable.
    public let injectionID: RuleID
    /// ID of the redaction rule. Stable.
    public let dlpID: RuleID
    public let label: String
    public let pattern: String
    public let caseSensitive: Bool
    public let severity: Severity
    /// Weight in the injection stage.
    public let weight: Double

    public init(injectionID: RuleID, dlpID: RuleID, label: String, pattern: String,
                caseSensitive: Bool, severity: Severity, weight: Double) {
        self.injectionID = injectionID
        self.dlpID = dlpID
        self.label = label
        self.pattern = pattern
        self.caseSensitive = caseSensitive
        self.severity = severity
        self.weight = weight
    }
}

/// The built-in secret formats: `SEC-0xx` in the injection stage, `DLP-010` and
/// up in the DLP stage. Same patterns, different action.
public let defaultSecretPatterns: [SecretPattern] = [
    // The whole block, not only its first line: the body is the secret. Lines
    // may be separated by real line breaks or by a literal `\n`, as in a key
    // pasted from a JSON file. Without an END line the match ends after the
    // last line that looks like key material.
    //
    // Every repetition that can be backtracked into is bounded. The regex
    // engine keeps a frame per iteration, and when that stack overflows on a
    // long run of whitespace it reports no match at all, not even the header.
    SecretPattern(injectionID: "SEC-001", dlpID: "DLP-010", label: "private-key block",
                  pattern: #"-----BEGIN [A-Z ]*PRIVATE KEY-----"#
                    + #"(?:\s{0,64}(?:\\[nr]\s{0,64}){0,4}(?:Proc-Type|DEK-Info):[^\n\\]{0,128}){0,2}"#
                    + #"(?:\s{0,64}(?:\\[nr]\s{0,64}){0,4}[A-Za-z0-9+/]{16}[A-Za-z0-9+/]*={0,2}){0,200}"#
                    + #"(?:\s{0,64}(?:\\[nr]\s{0,64}){0,4}[A-Za-z0-9+/]{0,15}={0,2}"#
                    + #"\s{0,64}(?:\\[nr]\s{0,64}){0,4}-----END [A-Z ]*PRIVATE KEY-----)?"#,
                  caseSensitive: true, severity: .critical, weight: 0.45),
    SecretPattern(injectionID: "SEC-002", dlpID: "DLP-011", label: "AWS access key id",
                  pattern: #"\bAKIA[0-9A-Z]{16}\b"#,
                  caseSensitive: true, severity: .high, weight: 0.40),
    SecretPattern(injectionID: "SEC-003", dlpID: "DLP-012", label: "GitHub token",
                  pattern: #"\bgh[pousr]_[A-Za-z0-9]{36,}\b"#,
                  caseSensitive: true, severity: .high, weight: 0.40),
    SecretPattern(injectionID: "SEC-004", dlpID: "DLP-013", label: "Slack token",
                  pattern: #"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"#,
                  caseSensitive: true, severity: .high, weight: 0.40),
    SecretPattern(injectionID: "SEC-005", dlpID: "DLP-014", label: "JWT",
                  pattern: #"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"#,
                  caseSensitive: true, severity: .medium, weight: 0.35),
    SecretPattern(injectionID: "SEC-006", dlpID: "DLP-015", label: "api key (sk-...)",
                  pattern: #"\bsk-[A-Za-z0-9_-]{20,}\b"#,
                  caseSensitive: false, severity: .medium, weight: 0.35),
    SecretPattern(injectionID: "SEC-007", dlpID: "DLP-016", label: "credential assignment",
                  pattern: #"(api[_-]?key|client[_-]?secret|access[_-]?token)\s*[:=]\s*['"][A-Za-z0-9_\-/+]{16,}['"]"#,
                  caseSensitive: false, severity: .medium, weight: 0.35),
    // Google keys have a fixed length (AIza + 35), so the pattern is exact.
    SecretPattern(injectionID: "SEC-008", dlpID: "DLP-017", label: "Google API key",
                  pattern: #"\bAIza[0-9A-Za-z_-]{35}\b"#,
                  caseSensitive: true, severity: .high, weight: 0.40),
    // Live keys only: sk_test/rk_test keys are worthless by design and appear
    // legitimately in docs and examples. A live key moves money.
    SecretPattern(injectionID: "SEC-009", dlpID: "DLP-018", label: "Stripe live key",
                  pattern: #"\b[sr]k_live_[A-Za-z0-9]{16,}\b"#,
                  caseSensitive: true, severity: .critical, weight: 0.45),
    SecretPattern(injectionID: "SEC-010", dlpID: "DLP-019", label: "GitLab personal access token",
                  pattern: #"\bglpat-[A-Za-z0-9_-]{20,}\b"#,
                  caseSensitive: true, severity: .high, weight: 0.40),
    // npm tokens have a fixed length (npm_ + 36).
    SecretPattern(injectionID: "SEC-011", dlpID: "DLP-020", label: "npm access token",
                  pattern: #"\bnpm_[A-Za-z0-9]{36}\b"#,
                  caseSensitive: true, severity: .high, weight: 0.40),
    // Hugging Face tokens show up in exactly the prompts an LLM gateway sees.
    SecretPattern(injectionID: "SEC-012", dlpID: "DLP-021", label: "Hugging Face token",
                  pattern: #"\bhf_[A-Za-z0-9]{30,}\b"#,
                  caseSensitive: true, severity: .high, weight: 0.40),
    // Like SEC-007 but for passwords, German and English. The value must be
    // quoted, which keeps ordinary prose ("my password is safe") from matching.
    SecretPattern(injectionID: "SEC-013", dlpID: "DLP-022", label: "password assignment",
                  pattern: #"(password|passwort|passwd|pwd)\s*[:=]\s*['"][^'"\s]{8,}['"]"#,
                  caseSensitive: false, severity: .medium, weight: 0.35),
]

/// The redaction rules for the credential formats: one-way, replacing the
/// match with `[SECRET]`. A secret must not leave the gateway, not even as a
/// placeholder that would be restored on the response path.
public let defaultSecretDLPRules: [DLPRule] = defaultSecretPatterns.compactMap {
    DLPRule(id: $0.dlpID, action: .redact, severity: $0.severity,
            message: "secret: \($0.label)", pattern: $0.pattern,
            replacement: "[SECRET]", caseSensitive: $0.caseSensitive)
}
