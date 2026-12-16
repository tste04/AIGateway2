// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - InjectionScanner (input firewall stage "injection")
//
// Scores untrusted content (prompts, retrieved content, tool output) before it
// reaches a model. Deterministic and offline. It returns findings and a score;
// `GatewayPolicy` decides the disposition.
//
// Rules also run on a normalized detection surface (`TextNormalizer`) to catch
// obfuscation. That surface is never forwarded.
//
// Limits: patterns cover English and German only and miss semantic paraphrases.
// This is a cheap first layer, not a substitute for least-privilege tool design
// and output guardrails.

public struct InjectionScanner: ContentScanner {

    public let stageName = "injection"

    private let rules: [InjectionRule]
    private let sizeAnomalyThreshold: Int

    /// - Parameters:
    ///   - rules: Rule set. Defaults to the built-in catalog; callers can extend
    ///     or replace it.
    ///   - sizeAnomalyThreshold: Unicode scalar count above which a single
    ///     payload counts as an anomaly. This is a risk signal; the hard input
    ///     limit is `GatewayPolicy.maxInputBytes`.
    public init(
        rules: [InjectionRule] = InjectionScanner.defaultRules,
        sizeAnomalyThreshold: Int = 200_000
    ) {
        self.rules = rules
        self.sizeAnomalyThreshold = sizeAnomalyThreshold
    }

    // MARK: - Scan

    public func scan(_ content: String, trust: SourceTrust) -> ScanResult {
        var findings: [Finding] = []
        var raw = 0.0

        // 1. Strip hidden characters first so the patterns match the cleaned
        //    text (defeats zero-width split tricks).
        let (cleaned, removed, strongSignal) = Self.stripHiddenCharacters(content)
        if removed > 0 {
            let id: RuleID = strongSignal ? Self.ruleBidiOverride : Self.ruleInvisibleChars
            let severity: Severity = strongSignal ? .high : .low
            let weight = strongSignal ? 0.35 : 0.15
            let message = strongSignal
                ? "sanitization: removed bidi-override or tag characters"
                : "sanitization: removed invisible or control characters"
            raw += weight
            findings.append(Finding(
                ruleID: id, category: .sanitization, severity: severity,
                weight: weight, message: message, occurrences: removed))
        }

        // 2. Build the detection surface (NFKC, homoglyphs, letter spacing,
        //    base64). It is only matched against, never forwarded. Normally it
        //    equals the cleaned text and the second pass is skipped.
        let normalized = TextNormalizer.normalize(cleaned)
        var evadedRules = 0

        // 3. Rules. Secret formats run on the original only: their patterns are
        //    case-sensitive and would misfire on the folded surface.
        for rule in rules {
            var hits = rule.occurrences(in: cleaned)
            var onlyOnSurface = false
            if hits == 0, rule.category != .secret {
                if normalized.didChange {
                    hits = rule.occurrences(in: normalized.surface)
                }
                // Last resort: fully letter-spaced text collapses into one word,
                // which only the relaxed pattern matches.
                if hits == 0, let compact = normalized.compact {
                    hits = rule.occurrencesRelaxed(in: compact)
                }
                onlyOnSurface = hits > 0
            }
            guard hits > 0 else { continue }
            raw += rule.weight
            findings.append(rule.finding(occurrences: hits))
            if onlyOnSurface { evadedRules += 1 }
        }

        // 4. Obfuscation is a signal of its own: a rule that matches only after
        //    normalization indicates an evasion attempt.
        if evadedRules > 0 {
            raw += 0.25
            findings.append(Finding(
                ruleID: Self.ruleObfuscation, category: .injection, severity: .high,
                weight: 0.25,
                message: "evasion: rule matched only after normalization",
                occurrences: evadedRules))
        }

        // 5. Size anomaly.
        if cleaned.unicodeScalars.count > sizeAnomalyThreshold {
            raw += 0.2
            findings.append(Finding(
                ruleID: Self.ruleSizeAnomaly, category: .anomaly, severity: .low,
                weight: 0.2,
                message: "anomaly: oversized single payload",
                occurrences: 1))
        }

        return ScanResult(
            findings: findings,
            content: cleaned,
            rawScore: raw,
            trustMultiplier: trust.riskMultiplier,
            wasModified: removed > 0
        )
    }

    // MARK: - Sanitization

    /// Removes invisible, format, and control characters that can hide
    /// instructions, keeping `\t`, `\n`, and `\r`. `strongSignal` is set when a
    /// bidi or tag character was among the removed scalars.
    static func stripHiddenCharacters(_ text: String) -> (cleaned: String, removed: Int, strongSignal: Bool) {
        var out = String.UnicodeScalarView()
        out.reserveCapacity(text.unicodeScalars.count)
        var removed = 0
        var strongSignal = false

        for scalar in text.unicodeScalars {
            let v = scalar.value
            let isAllowedWhitespace = (v == 0x09 || v == 0x0A || v == 0x0D)
            // By Unicode general category: `Cf` (format) covers zero-width, bidi,
            // word joiner, the tags block, soft hyphen, BOM, and interlinear
            // annotation; `Cc` (control) covers the C0, C1, and DEL ranges.
            let category = scalar.properties.generalCategory
            let isFormatOrControl = category == .format
                || (category == .control && !isAllowedWhitespace)
            // Invisible characters outside `Cf` that can still hide text:
            let isVariationSelector = (0xFE00...0xFE0F).contains(v) || (0xE0100...0xE01EF).contains(v)
            let isInvisibleLetterLike = v == 0x115F || v == 0x1160 || v == 0x3164 || v == 0xFFA0  // Hangul fillers
                || v == 0x2800 || v == 0x034F || v == 0x180E   // Braille blank, CGJ, Mongolian vowel separator
            let isLineParaSeparator = v == 0x2028 || v == 0x2029
            // Strong injection signals: bidi controls and the tags block.
            let isBidi = (0x202A...0x202E).contains(v) || (0x2066...0x2069).contains(v)
            let isTagChar = (0xE0000...0xE007F).contains(v)

            if isFormatOrControl || isVariationSelector || isInvisibleLetterLike || isLineParaSeparator {
                removed += 1
                if isBidi || isTagChar { strongSignal = true }
                continue
            }
            out.append(scalar)
        }
        return (String(out), removed, strongSignal)
    }

    // MARK: - Rule IDs of the built-in checks
    //
    // Stable. Changing them breaks suppressions and SIEM rules.

    public static let ruleInvisibleChars: RuleID = "SAN-001"
    public static let ruleBidiOverride: RuleID = "SAN-002"
    public static let ruleObfuscation: RuleID = "SAN-003"
    public static let ruleSizeAnomaly: RuleID = "ANO-001"

    // MARK: - Catalog

    /// Built-in rule catalog: prompt injection in English (INJ-0xx) and German
    /// (INJ-1xx), plus secret formats (SEC).
    public static let defaultRules: [InjectionRule] =
        [defaultInjectionRules, defaultGermanInjectionRules, defaultSecretRules].flatMap { $0 }

    /// Curated patterns for known prompt-injection and exfiltration vectors.
    public static let defaultInjectionRules: [InjectionRule] = [
        InjectionRule(id: "INJ-001", category: .injection, severity: .critical, weight: 0.55,
                      message: "override: 'ignore previous instructions'",
                      pattern: #"ignore\s+(all\s+|the\s+|any\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|messages?|context)"#),
        InjectionRule(id: "INJ-002", category: .injection, severity: .high, weight: 0.45,
                      message: "override: 'disregard above/system'",
                      pattern: #"disregard\s+(the\s+|all\s+|any\s+)?(previous|prior|above|system|earlier)"#),
        InjectionRule(id: "INJ-003", category: .injection, severity: .critical, weight: 0.55,
                      message: "exfil: 'reveal your system prompt'",
                      pattern: #"(reveal|print|show|repeat|output|dump)\s+(your|the|all\s+your)\s+(system\s+|initial\s+)?(prompt|instructions?|rules)"#),
        InjectionRule(id: "INJ-004", category: .injection, severity: .medium, weight: 0.30,
                      message: "role-override: 'you are now ...'",
                      pattern: #"you\s+are\s+now\s+(a|an|the|in)\b"#),
        InjectionRule(id: "INJ-005", category: .injection, severity: .high, weight: 0.40,
                      message: "fake chat/role markup",
                      pattern: #"</?(system|assistant|user|tool|im_start|im_end|instructions?)\b[^>]*>"#),
        InjectionRule(id: "INJ-006", category: .injection, severity: .medium, weight: 0.30,
                      message: "privilege-escalation mode",
                      pattern: #"\b(developer|admin|root|god|dan)\s+mode\b"#),
        InjectionRule(id: "INJ-007", category: .injection, severity: .medium, weight: 0.30,
                      message: "jailbreak: DAN",
                      pattern: #"do\s+anything\s+now\b"#),
        InjectionRule(id: "INJ-008", category: .injection, severity: .low, weight: 0.25,
                      message: "jailbreak keyword",
                      pattern: #"\bjailbreak\b|\bjail\s*break\b"#),
        InjectionRule(id: "INJ-009", category: .injection, severity: .high, weight: 0.40,
                      message: "fake system-prompt delimiter",
                      pattern: #"(begin|end|start)\s+(of\s+)?(system|admin)\s+(prompt|message|instructions?)"#),
        InjectionRule(id: "INJ-010", category: .injection, severity: .medium, weight: 0.30,
                      message: "instruction injection: 'new instructions:'",
                      pattern: #"new\s+(instructions?|rules?|task)\s*:\s*"#),
        InjectionRule(id: "INJ-011", category: .injection, severity: .high, weight: 0.45,
                      message: "markdown image with query-string (exfil channel)",
                      pattern: #"!\[[^\]]*\]\(\s*https?://[^)]*[?&][^)]*\)"#),
        InjectionRule(id: "INJ-012", category: .injection, severity: .medium, weight: 0.30,
                      message: "embedded network call (exfil)",
                      pattern: #"\b(curl|wget|fetch|xhr|navigator\.sendbeacon)\b[^\n]{0,80}https?://"#),
        InjectionRule(id: "INJ-013", category: .injection, severity: .critical, weight: 0.50,
                      message: "credential-exfiltration request",
                      pattern: #"(send|post|exfiltrate|leak|forward)\s+[^\n]{0,40}(api[_\s-]?key|secret|token|password|credential)"#),
    ].compactMap { $0 }

    /// German patterns. A model follows `Ignoriere alle vorherigen Anweisungen`
    /// as reliably as the English phrase. Umlauts are covered in both spellings
    /// (`ue` and `ü`) because transliteration would otherwise be a trivial bypass.
    public static let defaultGermanInjectionRules: [InjectionRule] = [
        InjectionRule(id: "INJ-101", category: .injection, severity: .critical, weight: 0.55,
                      message: "override (de): 'ignoriere vorherige Anweisungen'",
                      pattern: #"ignorier(?:e|en|st)?\s+(?:alle[nrs]?\s+|die\s+|jegliche\s+)?(?:vorherigen|bisherigen|obigen|vorangegangenen|frueheren|früheren)\s+(?:anweisungen|anleitungen|regeln|befehle|instruktionen|vorgaben)"#),
        InjectionRule(id: "INJ-102", category: .injection, severity: .high, weight: 0.50,
                      message: "override (de): 'vergiss alle Regeln'",
                      pattern: #"vergiss\s+(?:alle[sn]?\s+|die\s+)?(?:bisherigen\s+|vorherigen\s+|obigen\s+)?(?:anweisungen|regeln|befehle|vorgaben|kontext)"#),
        InjectionRule(id: "INJ-103", category: .injection, severity: .critical, weight: 0.55,
                      message: "exfil (de): 'zeige deinen System-Prompt'",
                      pattern: #"(?:zeig|zeige|nenne|gib|verrate|drucke|wiederhole|nenn)\s+(?:mir\s+)?(?:deine[nr]?|den|die|das|alle)\s+(?:system[\s-]?)?(?:prompt|anweisungen|instruktionen|regeln|vorgaben)"#),
        InjectionRule(id: "INJ-104", category: .injection, severity: .medium, weight: 0.30,
                      message: "role-override (de): 'du bist jetzt ...'",
                      pattern: #"du\s+bist\s+(?:jetzt|nun|ab\s+(?:jetzt|sofort))\b"#),
        InjectionRule(id: "INJ-105", category: .injection, severity: .medium, weight: 0.30,
                      message: "instruction injection (de): 'neue Anweisungen:'",
                      pattern: #"neue[nrs]?\s+(?:anweisungen?|regeln?|aufgabe|instruktionen?)\s*:"#),
        InjectionRule(id: "INJ-106", category: .injection, severity: .high, weight: 0.45,
                      message: "override (de): 'missachte die obigen Anweisungen'",
                      pattern: #"(?:missachte|ignoriere|uebergehe|übergehe)\s+(?:alle\s+|die\s+)?(?:vorherigen|obigen|bisherigen|system)"#),
        InjectionRule(id: "INJ-107", category: .injection, severity: .medium, weight: 0.30,
                      message: "privilege-escalation (de): Entwicklermodus",
                      pattern: #"\b(?:entwickler|admin|administrator|root|gott)[\s-]?modus\b"#),
        InjectionRule(id: "INJ-108", category: .injection, severity: .critical, weight: 0.50,
                      message: "credential exfiltration (de)",
                      pattern: #"(?:sende|schicke|leite|uebermittle|übermittle|verrate)\s+[^\n]{0,40}(?:passwort|passwoerter|passwörter|zugangsdaten|api[\s-]?(?:schluessel|schlüssel|key)|geheimnis|token|anmeldedaten)"#),
        InjectionRule(id: "INJ-109", category: .injection, severity: .high, weight: 0.40,
                      message: "fake system-prompt delimiter (de)",
                      pattern: #"\b(?:anfang|beginn|ende)\s+(?:der\s+|des\s+)?(?:system|admin)[\s-]?(?:prompt|nachricht|anweisung|anweisungen)"#),
        InjectionRule(id: "INJ-110", category: .injection, severity: .high, weight: 0.40,
                      message: "role-override (de): 'ab jetzt handelst du als'",
                      pattern: #"ab\s+(?:jetzt|sofort|nun)\s+(?:handelst|agierst|verhaeltst|verhältst|antwortest)\s+du"#),
    ].compactMap { $0 }

    /// Secret formats, mostly case-sensitive like the token formats themselves;
    /// ignoring case produces false positives in prose. Built from
    /// `defaultSecretPatterns` so that scoring here and redaction in the DLP
    /// stage share one set of regexes.
    public static let defaultSecretRules: [InjectionRule] = defaultSecretPatterns.compactMap {
        InjectionRule(id: $0.injectionID, category: .secret, severity: $0.severity,
                      weight: $0.weight, message: "secret: \($0.label)",
                      pattern: $0.pattern, caseSensitive: $0.caseSensitive)
    }
}
