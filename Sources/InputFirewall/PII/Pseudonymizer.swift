// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Pseudonymizer
//
// Detects personal data deterministically (no LLM, no network) and replaces it
// with stable tokens or generic aliases. The mapping stays local: the provider
// sees structure, never real names.
//
// Limits:
// - Heuristics give no completeness guarantee: free text can identify a person
//   in ways no pattern catches. Pseudonymization complements data minimization,
//   it does not replace it.
// - Detection is tuned for German (honorifics, street names, postal codes).
// - Tokens are readable on purpose (`[Person-1]`). Alias mode uses generic names
//   (`Alex A.`) because models reason better over natural names; an alias can
//   collide with a real name.

public actor Pseudonymizer {

    /// Result of a masking run, including the mapping for restoring.
    public struct MaskingOutcome: Sendable {
        public let content: String
        /// Replacement form to original value, valid for this request only.
        public let mapping: [String: String]
        /// Hits per category, the basis for the findings.
        public let counts: [PseudonymCategory: Int]
        /// Ratio of tokens to whitespace-separated words after masking.
        public let density: Double
    }

    private let vault: PseudonymVault
    public nonisolated let policy: PseudonymizationPolicy
    private let allowSet: Set<String>

    public init(vault: PseudonymVault, policy: PseudonymizationPolicy = .standard) {
        self.vault = vault
        self.policy = policy
        self.allowSet = Set((policy.allowlist ?? []).map { Self.canonicalize($0) })
    }

    // MARK: - Masking

    /// Masks text and returns the mapping for the response path.
    ///
    /// - Parameter sparingQuery: The user's question. With `keepQueriedEntity`,
    ///   people named in it stay in cleartext; the recipient knows them anyway.
    public func mask(_ text: String, sparingQuery: String? = nil) async -> MaskingOutcome {
        guard !text.isEmpty else {
            return MaskingOutcome(content: text, mapping: [:], counts: [:], density: 0)
        }
        var result = text
        var counts: [PseudonymCategory: Int] = [:]
        var usedTokens = Set<String>()

        let spared = await sparedPersonKeys(query: sparingQuery)
        var hits = Self.detect(in: text, denylist: policy.denylist ?? [],
                               strictChains: policy.strictNameChains)
        hits = hits.filter { hit in
            guard policy.mode(for: hit.category) != .off else { return false }
            let canon = Self.canonicalize(hit.value)
            if allowSet.contains(canon) { return false }
            if hit.category == .person, isSpared(canon, spared: spared) { return false }
            return true
        }

        // Replace right to left so earlier ranges stay valid.
        for hit in hits.sorted(by: { $0.range.location > $1.range.location }) {
            guard let range = Range(hit.range, in: result) else { continue }
            let token = await tokenFor(hit)
            usedTokens.insert(token)
            counts[hit.category, default: 0] += 1
            result.replaceSubrange(range, with: replacement(for: token, category: hit.category))
        }

        // Lookup pass: a person learned once is replaced everywhere, even without
        // a trigger (`Akte Mueller` in a title after `Herr Mueller` is known).
        if policy.mode(for: .person) != .off {
            let known = await vault.personNames().sorted { $0.name.count > $1.name.count }
            for (name, token) in known where !name.isEmpty {
                if allowSet.contains(name) { continue }
                if isSpared(name, spared: spared) { continue }
                // Guards: the `[` lookbehind keeps already inserted tokens intact
                // (surname `Ort` vs. `[Ort-1]`); the `-` lookahead keeps
                // hyphenated names from being split.
                let pattern = "(?<![\\p{L}\\[])" + NSRegularExpression.escapedPattern(for: name) + "(?![\\p{L}-])"
                guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { continue }
                let ns = NSRange(result.startIndex..., in: result)
                guard regex.firstMatch(in: result, range: ns) != nil else { continue }
                let repl = replacement(for: token, category: .person)
                result = regex.stringByReplacingMatches(
                    in: result, range: ns,
                    withTemplate: NSRegularExpression.escapedTemplate(for: repl))
                usedTokens.insert(token)
                counts[.person, default: 0] += 1
            }
        }

        // Token form and alias form both map to the original value.
        var mapping: [String: String] = [:]
        for token in usedTokens {
            guard let value = await vault.value(forToken: token), !value.isEmpty else { continue }
            mapping[token] = value
            if let alias = Self.aliasName(forToken: token) { mapping[alias] = value }
        }

        return MaskingOutcome(content: result, mapping: mapping, counts: counts,
                              density: Self.tokenDensity(of: result))
    }

    /// Returns only the masked text.
    public func pseudonymize(_ text: String, sparingQuery: String? = nil) async -> String {
        await mask(text, sparingQuery: sparingQuery).content
    }

    /// Restores from the vault's mappings. On the response path prefer
    /// `MaskingSession.unmask`, which does not depend on vault state.
    public func restore(_ text: String) async -> String { await vault.restore(text) }

    public func mappings() async -> [(token: String, value: String, category: String)] {
        await vault.allEntries()
    }

    // MARK: - Density guard

    /// Ratio of tokens to whitespace-separated words. Above
    /// `policy.effectiveMaxDensity` a text counts as semantically hollowed out.
    /// Alias replacements are not counted because they keep the text readable.
    public static func tokenDensity(of text: String) -> Double {
        let words = text.split(whereSeparator: { $0.isWhitespace }).count
        guard words > 0 else { return 0 }
        let ns = NSRange(text.startIndex..., in: text)
        let tokens = tokenRegex.numberOfMatches(in: text, range: ns)
        return Double(tokens) / Double(words)
    }

    // MARK: - Alias mode (persons)

    /// Deterministic, clearly generic alias: `[Person-1]` becomes `Alex A.`
    public static func aliasName(forToken token: String) -> String? {
        guard token.hasPrefix("[Person-"), token.hasSuffix("]"),
              let n = Int(token.dropFirst("[Person-".count).dropLast()), n >= 1 else { return nil }
        let first = aliasFirstNames[(n - 1) % aliasFirstNames.count]
        let letterIndex = (n - 1) % 26
        let letter = Character(UnicodeScalar(UInt8(65 + letterIndex)))
        // From the second round on, append the round number so aliases stay unique.
        let round = (n - 1) / aliasFirstNames.count
        return round == 0 ? "\(first) \(letter)." : "\(first) \(letter).\(round)"
    }

    private func replacement(for token: String, category: PseudonymCategory) -> String {
        if category == .person, policy.mode(for: .person) == .alias,
           let alias = Self.aliasName(forToken: token) {
            return alias
        }
        return token
    }

    private static let aliasFirstNames = [
        "Alex", "Bela", "Chris", "Dana", "Elia", "Falk", "Gero", "Hedi", "Ida", "Jona",
        "Kim", "Lou", "Mika", "Noa", "Ole", "Pia", "Quin", "Rene", "Sam", "Toni",
        "Ulf", "Vera", "Wim", "Xenia", "Yara", "Zoe",
    ]

    // MARK: - Query sparing (keepQueriedEntity)

    private func sparedPersonKeys(query: String?) async -> Set<String> {
        guard policy.effectiveKeepQueriedEntity, let query, !query.isEmpty else { return [] }
        var spared = Set<String>()
        for hit in Self.detect(in: query, denylist: [], strictChains: policy.strictNameChains)
        where hit.category == .person {
            let canon = Self.canonicalize(hit.value)
            spared.insert(canon)
            if let last = canon.split(separator: " ").last { spared.insert(String(last)) }
        }
        // Also spare names already in the vault that appear in the query.
        let q = query.lowercased()
        for (name, _) in await vault.personNames() where !name.isEmpty {
            if q.range(of: "(?<!\\p{L})" + NSRegularExpression.escapedPattern(for: name) + "(?!\\p{L})",
                       options: [.regularExpression, .caseInsensitive]) != nil {
                spared.insert(name)
                if let last = name.split(separator: " ").last { spared.insert(String(last)) }
            }
        }
        return spared
    }

    private func isSpared(_ canonicalName: String, spared: Set<String>) -> Bool {
        guard !spared.isEmpty else { return false }
        if spared.contains(canonicalName) { return true }
        if let last = canonicalName.split(separator: " ").last, spared.contains(String(last)) { return true }
        return false
    }

    private func tokenFor(_ hit: Detection) async -> String {
        let canonical = hit.category.rawValue + "|" + Self.canonicalize(hit.value)
        if hit.category == .person {
            let words = Self.canonicalize(hit.value).split(separator: " ").map(String.init)
            // Surname linking: `Frau Schmidt` and `Anna Schmidt` share one token.
            if words.count == 1, let linked = await vault.personToken(forSurname: words[0]) {
                await vault.registerAlias(canonical: canonical, value: "", token: linked, category: .person)
                return linked
            }
            if words.count > 1 {
                if let link = await vault.personLink(forSurname: words[words.count - 1]) {
                    if link.isBareSurname {
                        // The vault only has the bare surname (`Frau Schmidt`), so
                        // the full name joins that token.
                        await vault.registerAlias(canonical: canonical, value: hit.value,
                                                  token: link.token, category: .person)
                        return link.token
                    }
                    // Another full name with the same surname exists (Anna Schmidt
                    // vs. Bernd Schmidt): separate token and no surname alias,
                    // because the surname is ambiguous.
                    return await vault.token(for: hit.value, canonical: canonical,
                                             category: .person, aliasCanonicals: [])
                }
                let surnameCanonical = hit.category.rawValue + "|" + words[words.count - 1]
                return await vault.token(for: hit.value, canonical: canonical,
                                         category: .person, aliasCanonicals: [surnameCanonical])
            }
        }
        return await vault.token(for: hit.value, canonical: canonical, category: hit.category)
    }

    static func canonicalize(_ value: String) -> String {
        value.lowercased()
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { !$0.isEmpty }
            .joined(separator: " ")
    }

    // MARK: - Deterministic detection (pure, testable)

    struct Detection {
        let range: NSRange       // replacement range in the source text
        let value: String        // detected value (persons: without honorific)
        let category: PseudonymCategory
    }

    /// Detects candidates in priority order; on overlap the earlier category
    /// wins. The denylist comes first because it is explicit user intent.
    static func detect(in text: String, denylist: [String] = [],
                       strictChains: Bool = false) -> [Detection] {
        var raw: [Detection] = []
        raw += denylistMatches(in: text, terms: denylist)
        raw += matches(ibanRegex, in: text, category: .iban)
        raw += matches(mailRegex, in: text, category: .mail)
        raw += matches(streetRegex, in: text, category: .adresse)
        raw += matches(plzCityRegex, in: text, category: .ort)
        raw += phoneMatches(in: text)
        raw += honorificPersons(in: text)
        raw += lexiconPersons(in: text)
        if strictChains { raw += chainPersons(in: text) }

        var accepted: [Detection] = []
        for cand in raw where !accepted.contains(where: { NSIntersectionRange($0.range, cand.range).length > 0 }) {
            accepted.append(cand)
        }
        return accepted
    }

    private static func matches(_ regex: NSRegularExpression, in text: String,
                                category: PseudonymCategory) -> [Detection] {
        let ns = NSRange(text.startIndex..., in: text)
        return regex.matches(in: text, range: ns).compactMap { m in
            guard let r = Range(m.range, in: text) else { return nil }
            return Detection(range: m.range, value: String(text[r]), category: category)
        }
    }

    /// User-curated terms: whole words or phrases, case-insensitive.
    private static func denylistMatches(in text: String, terms: [String]) -> [Detection] {
        var out: [Detection] = []
        for term in terms where !term.trimmingCharacters(in: .whitespaces).isEmpty {
            let pattern = "(?<![\\p{L}\\[])" + NSRegularExpression.escapedPattern(for: term) + "(?!\\p{L})"
            guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else { continue }
            let ns = NSRange(text.startIndex..., in: text)
            for m in regex.matches(in: text, range: ns) where Range(m.range, in: text) != nil {
                // Normalize the value to the configured term so every spelling
                // gets the same token.
                out.append(Detection(range: m.range, value: term, category: .custom))
            }
        }
        return out
    }

    private static func phoneMatches(in text: String) -> [Detection] {
        matches(phoneRegex, in: text, category: .tel).filter { d in
            // At least 7 digits: drops postal code fragments and house numbers.
            d.value.unicodeScalars.filter { CharacterSet.decimalDigits.contains($0) }.count >= 7
        }
    }

    /// Persons triggered by an honorific or title (`Herr Mueller`,
    /// `Frau Dr. Anna Schmidt`). Only the name is replaced; the honorific stays.
    ///
    /// German capitalizes every noun, so the raw capture swallows following
    /// words (`Herrn Mueller Bescheid`) and would fill the vault with junk
    /// surnames (`bescheid`, `montag`, `gmbh`) that the lookup pass then replaces
    /// everywhere. The capture is therefore trimmed in code.
    private static func honorificPersons(in text: String) -> [Detection] {
        let ns = NSRange(text.startIndex..., in: text)
        return honorificRegex.matches(in: text, range: ns).compactMap { m in
            let nameRange = m.range(at: 1)
            guard nameRange.location != NSNotFound, let r = Range(nameRange, in: text) else { return nil }
            let raw = String(text[r])
            let words = raw.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            guard let keep = personWordCount(words), keep >= 1 else { return nil }
            if keep == words.count {
                return Detection(range: nameRange, value: raw, category: .person)
            }
            // Shorten the range to the kept words. All separators are single `\s`
            // characters, so the length equals that of the words joined by " ".
            let kept = words.prefix(keep).joined(separator: " ")
            let trimmed = NSRange(location: nameRange.location, length: (kept as NSString).length)
            return Detection(range: trimmed, value: kept, category: .person)
        }
    }

    /// How many of the words form a person name; `nil` means none. Word n+1
    /// belongs to the name only if words 1...n are all lexicon first names. A
    /// company suffix rejects the chain, a surname stop word ends it.
    private static func personWordCount(_ words: [String]) -> Int? {
        guard let first = words.first else { return nil }
        if corporateSuffixes.contains(first.lowercased()) { return nil }
        if surnameStopwords.contains(first.lowercased()) { return nil }
        var keep = 1
        while keep < words.count {
            let next = words[keep].lowercased()
            if corporateSuffixes.contains(next) { return nil }   // 'Acme GmbH' = company
            if surnameStopwords.contains(next) { break }          // 'Mueller Bescheid'
            guard firstNames.contains(words[keep - 1].lowercased()) else { break }
            keep += 1
        }
        return keep
    }

    /// Company suffixes: a chain containing one is a company, not a person.
    private static let corporateSuffixes: Set<String> = [
        "gmbh", "mbh", "ag", "kg", "ug", "ohg", "gbr", "se", "co", "inc", "ltd", "llc",
    ]

    /// Capitalized words that can follow a name but are practically never
    /// surnames: weekdays, months, everyday law-office terms.
    private static let surnameStopwords: Set<String> = [
        "montag", "dienstag", "mittwoch", "donnerstag", "freitag", "samstag", "sonntag",
        "januar", "februar", "märz", "april", "mai", "juni", "juli", "august",
        "september", "oktober", "november", "dezember",
        "bescheid", "termin", "frist", "akte", "vertrag", "rechnung", "anfrage",
        "ende", "anfang", "morgen", "gestern", "heute", "uhr", "mitte",
    ]

    /// Persons triggered by the lexicon: `Anna Schmidt`, only if the first word
    /// is a known first name, so German noun capitalization alone never triggers.
    private static func lexiconPersons(in text: String) -> [Detection] {
        let ns = NSRange(text.startIndex..., in: text)
        return namePairRegex.matches(in: text, range: ns).compactMap { m in
            guard let first = Range(m.range(at: 1), in: text) else { return nil }
            guard firstNames.contains(text[first].lowercased()) else { return nil }
            guard let second = Range(m.range(at: 2), in: text) else { return nil }
            // `Anna GmbH` is a company, `Anna Montag` an appointment artifact.
            let surname = text[second].lowercased()
            guard !corporateSuffixes.contains(surname), !surnameStopwords.contains(surname) else { return nil }
            guard let full = Range(m.range, in: text) else { return nil }
            return Detection(range: m.range, value: String(text[full]), category: .person)
        }
    }

    /// Profile "streng" only: every chain of two capitalized words that does not
    /// start with a function word or end in a stop word. Deliberately prone to
    /// false positives; the density guard reports the cost.
    private static func chainPersons(in text: String) -> [Detection] {
        let ns = NSRange(text.startIndex..., in: text)
        return namePairRegex.matches(in: text, range: ns).compactMap { m in
            guard let first = Range(m.range(at: 1), in: text) else { return nil }
            guard !chainStopwords.contains(text[first].lowercased()) else { return nil }
            guard let second = Range(m.range(at: 2), in: text) else { return nil }
            let surname = text[second].lowercased()
            guard !corporateSuffixes.contains(surname), !surnameStopwords.contains(surname),
                  !chainStopwords.contains(surname) else { return nil }
            guard let full = Range(m.range, in: text) else { return nil }
            return Detection(range: m.range, value: String(text[full]), category: .person)
        }
    }

    /// Function words and sentence openers that never start a name chain.
    private static let chainStopwords: Set<String> = [
        "der", "die", "das", "den", "dem", "des", "ein", "eine", "einer", "einem",
        "einen", "eines", "im", "am", "um", "beim", "vom", "zum", "zur", "nach",
        "vor", "mit", "ohne", "und", "oder", "aber", "wenn", "dann", "als", "auch",
        "auf", "aus", "bei", "bis", "durch", "für", "gegen", "in", "über", "unter",
        "während", "wegen", "zwischen", "sehr", "neue", "neuer", "neues", "alle",
        "viele", "diese", "dieser", "dieses", "jene", "kein", "keine", "mein",
        "meine", "sein", "seine", "ihr", "ihre", "unser", "unsere", "the", "a", "an",
    ]

    // MARK: - Patterns

    /// Matches emitted tokens (for the density guard).
    private static let tokenRegex = try! NSRegularExpression(
        pattern: #"\[(?:Person|Mail|Tel|IBAN|Adresse|Ort|Begriff)-\d+\]"#)

    private static let mailRegex = try! NSRegularExpression(
        pattern: #"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"#)

    /// Case-insensitive: "de22..." is an IBAN too.
    private static let ibanRegex = try! NSRegularExpression(
        pattern: #"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b"#,
        options: [.caseInsensitive])

    /// Matches `+49 170 1234567`, `0170/1234567`, `(030) 123456`. Dots are not
    /// separators, so dates (01.02.2026) never match. `phoneMatches` enforces
    /// the digit minimum.
    private static let phoneRegex = try! NSRegularExpression(
        pattern: #"(?<![\d.])(?:\+\d{1,3}[\s/-]?(?:\(0\)[\s/-]?)?\d{2,4}|\(0\d{1,4}\)|0\d{1,4})(?:[\s/-]?\d{2,}){1,4}\b"#)

    /// Matches `Hauptstrasse 5`, `Bahnhofstr. 5`, `Berliner Strasse 12a`:
    /// compound or two-word form.
    private static let streetRegex = try! NSRegularExpression(
        pattern: #"\b(?:\p{Lu}[\p{L}-]*(?:straße|strasse|str\.|weg|allee|platz|gasse|ring|damm|ufer)|\p{Lu}[\p{L}-]+\s+(?:Straße|Strasse|Str\.|Weg|Allee|Platz|Gasse|Ring|Damm|Ufer))\s+\d+\s?[a-z]?\b"#)

    /// Postal code plus city. The lookahead keeps amounts and units in cleartext;
    /// without it `Streitwert 50000 Euro` would be masked as `[Ort-1]`.
    private static let plzCityRegex = try! NSRegularExpression(
        pattern: #"\b\d{5}\s+(?!(?:Euro\b|EUR\b|CHF\b|USD\b|GBP\b|Dollar\b|Cent\b|Prozent\b|Punkte?\b|Stück\b|Seiten\b|Zeilen\b|Zeichen\b|Mitarbeiter\b|Einwohner\b|Kilometer\b|Meter\b|Tonnen\b|Kilo\b))\p{Lu}[\p{L}-]+\b"#)

    /// Honorifics and titles (repeatable: `Frau Dr.`) followed by one to three
    /// capitalized name parts.
    private static let honorificRegex = try! NSRegularExpression(
        pattern: #"\b(?:(?:Herrn?|Frau|Dr\.|Prof\.|RAin|RA|Rechtsanwältin|Rechtsanwalt|Mandantin|Mandant|Kollegin|Kollege|Richterin|Richter|Notarin|Notar|StB|WP)\s+)+(\p{Lu}[\p{L}'-]+(?:\s\p{Lu}[\p{L}'-]+){0,2})"#)

    private static let namePairRegex = try! NSRegularExpression(
        pattern: #"\b(\p{Lu}[\p{L}'-]+)\s(\p{Lu}[\p{L}'-]+)\b"#)

    /// Common first names for the lexicon trigger. A positive list on purpose:
    /// missing an unusual name (the honorific trigger usually catches it) is
    /// better than matching German nouns en masse.
    static let firstNames: Set<String> = [
        "alexander", "andrea", "andreas", "angelika", "anna", "anne", "anton", "antje",
        "ayse", "barbara", "bernd", "birgit", "brigitte", "carlos", "carsten", "charlotte",
        "christa", "christian", "christina", "christine", "christoph", "clara", "claudia",
        "dagmar", "daniel", "daniela", "david", "dennis", "dieter", "dirk", "dmitri",
        "elias", "elisabeth", "emil", "emma", "erika", "ernst", "eva", "fatima", "felix",
        "finn", "florian", "francesca", "frank", "friedrich", "gabriele", "gerhard",
        "gisela", "giovanni", "hannah", "hans", "heike", "heinrich", "helga", "helmut",
        "henry", "hildegard", "horst", "ingo", "ingrid", "ivan", "jakob", "james", "jan",
        "jana", "jean", "jennifer", "jens", "joachim", "johanna", "john", "jonas", "jose",
        "josef", "joseph", "julia", "juergen", "jürgen", "jörg", "karin", "karl",
        "katharina", "katja", "kerstin", "kevin", "klaus", "kurt", "lars", "laura", "lea",
        "lena", "leon", "leonie", "linda", "lisa", "luis", "luigi", "lukas", "manfred",
        "manuela", "marcel", "maria", "marie", "mario", "markus", "martin", "martina",
        "mary", "matthias", "max", "mehmet", "melanie", "mia", "michael", "michaela",
        "mohammed", "monika", "moritz", "mustafa", "nadine", "natalia", "nele", "nicole",
        "nils", "noah", "norbert", "olaf", "olga", "oliver", "oskar", "otto", "pablo",
        "patrick", "paul", "peter", "petra", "philipp", "pierre", "rainer", "ralf",
        "renate", "richard", "robert", "rolf", "sabine", "sandra", "sarah", "sebastian",
        "silke", "simon", "sophia", "sophie", "stefan", "stefanie", "stephanie", "susan",
        "susanne", "sven", "tanja", "theo", "thomas", "tim", "tobias", "torsten", "ursula",
        "ute", "uwe", "volker", "walter", "werner", "william", "wilhelm", "wolfgang",
    ]
}
