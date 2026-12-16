// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Vault
//
// Maps original values to tokens and back, stored as a 0600 JSON file. Tokens
// are stable across restarts: the same person always gets the same token, which
// keeps answers coherent and raises the cache hit rate.
//
// A vault belongs to exactly one partition. Two tenants must not share a vault,
// or their token spaces would mix. Build the path with
// `PseudonymVault.url(baseDirectory:partition:)` and derive the partition from
// `Principal.cachePartition` or the tenant.

public actor PseudonymVault {

    struct Entry: Codable {
        let token: String
        let value: String      // display value (first one seen)
        let canonical: String  // normalized key ("person|anna schmidt")
        let category: String
    }

    private var entries: [Entry] = []
    private var canonicalToToken: [String: String] = [:]
    private var tokenToValue: [String: String] = [:]
    private var counters: [String: Int] = [:]
    private let fileURL: URL?
    private let onWarning: (@Sendable (String) -> Void)?

    /// - Parameters:
    ///   - fileURL: Storage file (0600). `nil` means in-memory only.
    ///   - onWarning: Diagnostics sink, injected so the core does not depend on
    ///     a logging framework.
    public init(fileURL: URL?, onWarning: (@Sendable (String) -> Void)? = nil) {
        self.fileURL = fileURL
        self.onWarning = onWarning
        reloadAndMerge()
    }

    /// Path of a partition-bound vault. The partition is escaped so that tenant
    /// or scope strings cannot be used for path tricks.
    public static func url(baseDirectory: URL, partition: String) -> URL {
        let safe = partition.unicodeScalars.map { s -> String in
            let ok = CharacterSet.alphanumerics.contains(s) || s == "-" || s == "_"
            return ok ? String(s) : String(format: "%%%02X", s.value)
        }.joined()
        return baseDirectory.appendingPathComponent("pseudonyms-\(safe.isEmpty ? "default" : safe).json")
    }

    /// Reads the file and merges it into the in-memory state. Several processes
    /// can share one file, so it is reloaded under the file lock before every
    /// mint to keep counters and mappings consistent.
    ///
    /// An undecodable file is moved aside (`.corrupt`) and reported through
    /// `onWarning` rather than silently treated as empty: the counters restart,
    /// so new tokens can repeat ones already handed out for other people.
    private func reloadAndMerge() {
        guard let fileURL, let data = try? Data(contentsOf: fileURL) else { return }
        guard let stored = try? JSONDecoder().decode([Entry].self, from: data) else {
            let aside = fileURL.appendingPathExtension("corrupt")
            try? FileManager.default.removeItem(at: aside)
            try? FileManager.default.moveItem(at: fileURL, to: aside)
            onWarning?("vault file unreadable, moved aside to \(aside.lastPathComponent); counters restart, verify old mappings manually")
            return
        }
        for e in stored where canonicalToToken[e.canonical] == nil {
            entries.append(e)
            canonicalToToken[e.canonical] = e.token
            if tokenToValue[e.token] == nil, !e.value.isEmpty { tokenToValue[e.token] = e.value }
        }
        // Rebuild the counters from the highest assigned suffix ("[Person-12]").
        for e in entries {
            let body = e.token.dropFirst().dropLast()
            let parts = body.split(separator: "-", maxSplits: 1)
            if parts.count == 2, let n = Int(parts[1]) {
                let prefix = String(parts[0])
                counters[prefix] = max(counters[prefix] ?? 0, n)
            }
        }
    }

    /// Exclusive file lock around reload, mint, and save. Prevents lost updates
    /// and duplicate token numbers between concurrent processes.
    private func withFileLock<T>(_ body: () -> T) -> T {
        guard let fileURL else { return body() }
        // Create the directory before taking the lock, otherwise the very first
        // mint would run unlocked.
        try? FileManager.default.createDirectory(
            at: fileURL.deletingLastPathComponent(), withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        let lockPath = fileURL.path + ".lock"
        let fd = open(lockPath, O_CREAT | O_RDWR, 0o600)
        guard fd >= 0 else { return body() }
        defer { close(fd) }
        _ = flock(fd, LOCK_EX)
        defer { _ = flock(fd, LOCK_UN) }
        return body()
    }

    /// Returns the stable token for an original value, minting one if needed.
    func token(for value: String, canonical: String, category: PseudonymCategory,
               aliasCanonicals: [String] = []) -> String {
        if let existing = canonicalToToken[canonical] {
            registerAliases(aliasCanonicals, token: existing, category: category)
            return existing
        }
        return withFileLock {
            reloadAndMerge()
            if let existing = canonicalToToken[canonical] {
                registerAliases(aliasCanonicals, token: existing, category: category)
                return existing
            }
            let next = (counters[category.tokenPrefix] ?? 0) + 1
            counters[category.tokenPrefix] = next
            let token = "[\(category.tokenPrefix)-\(next)]"
            append(Entry(token: token, value: value, canonical: canonical, category: category.rawValue))
            registerAliases(aliasCanonicals, token: token, category: category)
            save()
            return token
        }
    }

    /// Existing person mapping for a surname, with whether it comes from a bare
    /// surname mention or from a full name. Guards against namesakes:
    /// "Bernd Schmidt" must not be merged into the token of "Anna Schmidt".
    func personLink(forSurname surname: String) -> (token: String, isBareSurname: Bool)? {
        let s = surname.lowercased()
        let prefix = PseudonymCategory.person.rawValue + "|"
        var fullMatch: String?
        for e in entries where e.category == PseudonymCategory.person.rawValue {
            let name = e.canonical.hasPrefix(prefix) ? String(e.canonical.dropFirst(prefix.count)) : e.canonical
            if name == s {
                // A real bare mention (`Frau Schmidt` seen first) carries a value.
                // A surname alias derived from `Anna Schmidt` has an empty value
                // and counts as the full name, so `Bernd Schmidt` is not merged.
                if e.value.isEmpty { fullMatch = fullMatch ?? e.token; continue }
                return (e.token, true)
            }
            if name.hasSuffix(" " + s), fullMatch == nil { fullMatch = e.token }
        }
        if let fullMatch { return (fullMatch, false) }
        return nil
    }

    /// Finds an existing person token whose canonical name equals or ends with
    /// this surname (links `Frau Schmidt` to `Anna Schmidt`).
    func personToken(forSurname surname: String) -> String? {
        let s = surname.lowercased()
        let prefix = PseudonymCategory.person.rawValue + "|"
        for e in entries where e.category == PseudonymCategory.person.rawValue {
            let name = e.canonical.hasPrefix(prefix) ? String(e.canonical.dropFirst(prefix.count)) : e.canonical
            if name == s || name.hasSuffix(" " + s) { return e.token }
        }
        return nil
    }

    /// Registers an additional key for an existing token (surname linking)
    /// without minting a new one.
    func registerAlias(canonical: String, value: String, token: String, category: PseudonymCategory) {
        guard canonicalToToken[canonical] == nil else { return }
        withFileLock {
            reloadAndMerge()
            guard canonicalToToken[canonical] == nil else { return }
            canonicalToToken[canonical] = token
            entries.append(Entry(token: token, value: value, canonical: canonical, category: category.rawValue))
            if tokenToValue[token] == nil, !value.isEmpty { tokenToValue[token] = value }
            save()
        }
    }

    /// Restores from the vault's mappings (tokens and alias forms). On the
    /// response path prefer `MaskingSession.unmask`.
    func restore(_ text: String) -> String {
        guard !text.isEmpty, !tokenToValue.isEmpty else { return text }
        // Replace the longest search form (token or alias name) first, as
        // `MaskingSession.unmask` does: the alias `Alex A.` is a prefix of
        // `Alex A.1`. Sorting also keeps the result independent of dictionary
        // iteration order, which Swift randomizes per process.
        var forms: [(search: String, value: String)] = []
        for (token, value) in tokenToValue {
            forms.append((token, value))
            if let alias = Pseudonymizer.aliasName(forToken: token) {
                forms.append((alias, value))
            }
        }
        var out = text
        for form in forms.sorted(by: { $0.search.count > $1.search.count }) {
            out = out.replacingOccurrences(of: form.search, with: form.value)
        }
        return out
    }

    func value(forToken token: String) -> String? { tokenToValue[token] }

    /// All known person names (canonical form) with their tokens, for the lookup
    /// pass that replaces a learned name everywhere.
    func personNames() -> [(name: String, token: String)] {
        let prefix = PseudonymCategory.person.rawValue + "|"
        return entries.compactMap { e in
            guard e.category == PseudonymCategory.person.rawValue,
                  e.canonical.hasPrefix(prefix) else { return nil }
            let name = String(e.canonical.dropFirst(prefix.count))
            return name.isEmpty ? nil : (name: name, token: e.token)
        }
    }

    /// All mappings in cleartext, for local inspection by the operator.
    public func allEntries() -> [(token: String, value: String, category: String)] {
        var seen = Set<String>()
        var out: [(token: String, value: String, category: String)] = []
        for e in entries where !e.value.isEmpty && seen.insert(e.token).inserted {
            out.append((token: e.token, value: e.value, category: e.category))
        }
        return out
    }

    private func registerAliases(_ canonicals: [String], token: String, category: PseudonymCategory) {
        var changed = false
        for c in canonicals where canonicalToToken[c] == nil {
            canonicalToToken[c] = token
            entries.append(Entry(token: token, value: "", canonical: c, category: category.rawValue))
            changed = true
        }
        if changed { save() }
    }

    private func append(_ e: Entry) {
        entries.append(e)
        canonicalToToken[e.canonical] = e.token
        if tokenToValue[e.token] == nil, !e.value.isEmpty { tokenToValue[e.token] = e.value }
    }

    private func save() {
        guard let fileURL else { return }
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(entries) else {
            onWarning?("vault mapping not encodable — mapping is NOT persisted")
            return
        }
        // Crash-safe: write a 0600 temp file, then rename(2), which is atomic and
        // behaves the same on macOS and Linux. `FileManager.replaceItemAt` is
        // unreliable in corelibs-foundation and can remove the target on failure.
        let tmp = fileURL.deletingLastPathComponent()
            .appendingPathComponent(fileURL.lastPathComponent + ".tmp")
        try? FileManager.default.removeItem(at: tmp)
        guard FileManager.default.createFile(atPath: tmp.path, contents: data,
                                             attributes: [.posixPermissions: 0o600]),
              rename(tmp.path, fileURL.path) == 0 else {
            onWarning?("vault file not writable (errno \(errno)) — mapping only in memory")
            return
        }
    }
}
