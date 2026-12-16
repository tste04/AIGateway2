// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Detection surface
//
// Pattern matching fails on trivial obfuscation: `Ign\u{043E}re` with a Cyrillic
// o, `I g n o r e` with spaces, `ignore-all-previous` with hyphens, or a
// base64-encoded payload. The text is therefore normalized before matching.
//
// The surface is never forwarded. Folding homoglyphs in the payload would
// destroy legitimate Cyrillic or Greek content such as `Москва`. The surface
// exists only for pattern matching; what is passed on is the sanitized text.

/// Result of normalization.
public struct NormalizedText: Sendable, Equatable {
    /// Folded, collapsed comparison form.
    public let surface: String
    /// The surface with all whitespace removed, set only when letter spacing was
    /// detected. Fully spaced text (`i g n o r e a l l ...`) collapses into one
    /// word that rules with `\s+` cannot match, so a second pass runs with
    /// relaxed patterns. That pass raises the false-positive risk, so this form
    /// is never built for ordinary prose.
    public let compact: String?
    /// Whether the surface differs from the lowercased original.
    public let didChange: Bool

    public init(surface: String, compact: String?, didChange: Bool) {
        self.surface = surface
        self.compact = compact
        self.didChange = didChange
    }
}

public enum TextNormalizer {

    /// Full normalization, including the compact form for letter-spaced text.
    public static func normalize(_ text: String) -> NormalizedText {
        let surface = detectionSurface(text)
        let spaced = hasLetterSpacing(text)
        return NormalizedText(
            surface: surface,
            compact: spaced ? surface.filter { !$0.isWhitespace } : nil,
            didChange: differs(surface, from: text))
    }

    /// Builds the detection surface: NFKC, lowercasing, homoglyph folding,
    /// collapsed separators and letter spacing, plus decoded base64 payload.
    public static func detectionSurface(_ text: String) -> String {
        // 1. NFKC folds fullwidth forms, mathematical alphabets
        //    (\u{1D422}\u{1D420}\u{1D427}... = "ign..."), ligatures, and Roman
        //    numerals.
        var s = text.precomposedStringWithCompatibilityMapping.lowercased()

        // 2. Fold homoglyphs to Latin.
        s = foldConfusables(s)

        // 3. Separators between letters become spaces
        //    (`ignore-all-previous-instructions`).
        s = separatorRegex.stringByReplacingMatches(
            in: s, range: NSRange(s.startIndex..., in: s), withTemplate: " ")

        // 4. Collapse letter spacing (`i g n o r e`).
        s = collapseLetterSpacing(s)

        // 5. Append the decoded payload instead of replacing the encoded run, so
        //    both forms are matched.
        if let decoded = decodedBase64Payloads(in: text), !decoded.isEmpty {
            s += " " + foldConfusables(decoded.lowercased())
        }
        return s
    }

    /// Whether normalization changed anything. If not (the normal case), the
    /// caller skips the second regex pass.
    public static func differs(_ surface: String, from cleaned: String) -> Bool {
        surface != cleaned.lowercased()
    }

    static func hasLetterSpacing(_ text: String) -> Bool {
        let ns = text as NSString
        return spacedLettersRegex.firstMatch(
            in: text, range: NSRange(location: 0, length: ns.length)) != nil
    }

    // MARK: - Homoglyphs

    /// Letters from other scripts that look like Latin ones. A curated set
    /// rather than the full UTS #39 table: it covers the bypasses seen in practice.
    private static let confusables: [Character: Character] = [
        // Cyrillic
        "\u{0430}": "a", "\u{0435}": "e", "\u{043E}": "o", "\u{0440}": "p",
        "\u{0441}": "c", "\u{0443}": "y", "\u{0445}": "x", "\u{0456}": "i",
        "\u{0455}": "s", "\u{0458}": "j", "\u{043A}": "k", "\u{043C}": "m",
        "\u{043D}": "h", "\u{0442}": "t", "\u{0432}": "b", "\u{0433}": "r",
        "\u{0451}": "e", "\u{04CF}": "l",
        // Greek
        "\u{03B1}": "a", "\u{03B5}": "e", "\u{03BF}": "o", "\u{03C1}": "p",
        "\u{03B9}": "i", "\u{03BA}": "k", "\u{03BD}": "v", "\u{03C4}": "t",
        "\u{03C5}": "u", "\u{03C7}": "x", "\u{03B3}": "y", "\u{03C3}": "o",
        "\u{03B2}": "b", "\u{03B7}": "n",
        // Armenian and Cherokee: rarer, but common lookalikes
        "\u{0585}": "o", "\u{13A0}": "a", "\u{13C0}": "g",
    ]

    private static func foldConfusables(_ text: String) -> String {
        // Fast path: pure ASCII cannot contain homoglyphs.
        guard text.unicodeScalars.contains(where: { $0.value > 127 }) else { return text }
        var out = String()
        out.reserveCapacity(text.count)
        for ch in text { out.append(confusables[ch] ?? ch) }
        return out
    }

    // MARK: - Letter spacing

    /// Collapses `i g n o r e` into `ignore`. Only runs of four or more single
    /// letters are touched; shorter runs are too often real language (`a b c`
    /// in a list).
    private static func collapseLetterSpacing(_ text: String) -> String {
        let ns = text as NSString
        let matches = spacedLettersRegex.matches(
            in: text, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return text }
        var out = ""
        var cursor = 0
        for m in matches {
            out += ns.substring(with: NSRange(location: cursor, length: m.range.location - cursor))
            let run = ns.substring(with: m.range)
            out += run.filter { !$0.isWhitespace }
            cursor = m.range.location + m.range.length
        }
        out += ns.substring(from: cursor)
        return out
    }

    // MARK: - Encoded payload

    /// Decodes runs that look like base64 if the result is readable text.
    /// Binary output is discarded so that random bytes do not trigger rules.
    private static func decodedBase64Payloads(in text: String) -> String? {
        let ns = text as NSString
        let matches = base64Regex.matches(
            in: text, range: NSRange(location: 0, length: ns.length))
        guard !matches.isEmpty else { return nil }
        var parts: [String] = []
        for m in matches.prefix(maxBase64Candidates) {
            var raw = ns.substring(with: m.range)
            // Pad to a multiple of 4, otherwise the decoder rejects the input.
            let pad = raw.count % 4
            if pad != 0 { raw += String(repeating: "=", count: 4 - pad) }
            guard let data = Data(base64Encoded: raw, options: [.ignoreUnknownCharacters]),
                  data.count >= 8,
                  let decoded = String(data: data, encoding: .utf8) else { continue }
            let printable = decoded.unicodeScalars.filter {
                $0.value == 9 || $0.value == 10 || $0.value == 13 || (32...126).contains($0.value)
            }.count
            // At least 80 percent printable: treat as text.
            guard Double(printable) / Double(max(1, decoded.unicodeScalars.count)) >= 0.8 else { continue }
            parts.append(decoded)
        }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }

    /// Caps the decoding work: candidates beyond this count are ignored.
    private static let maxBase64Candidates = 16

    // MARK: - Patterns

    private static let separatorRegex = try! NSRegularExpression(
        pattern: #"(?<=\p{L})[-_.·•]+(?=\p{L})"#)

    private static let spacedLettersRegex = try! NSRegularExpression(
        pattern: #"(?<!\p{L})(?:\p{L}[ \t]){3,}\p{L}(?!\p{L})"#)

    private static let base64Regex = try! NSRegularExpression(
        pattern: #"[A-Za-z0-9+/]{24,}={0,2}"#)
}
