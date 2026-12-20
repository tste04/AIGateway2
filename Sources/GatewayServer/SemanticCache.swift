// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Semantic cache
//
// Runs after the firewall and after masking (see docs/architecture.md): placed
// earlier it could be filled with poisoned prompts and would index cleartext.
//
// Invariants:
// 1. The key carries the partition and the semantic search stays within it, so
//    a response never reaches a caller with different permissions.
// 2. The masked response is stored. Each caller resolves the placeholders with
//    its own mapping; an unmasked entry would leak PII within a partition.
// 3. The entity guard runs before similarity: "revenue Q3" and "revenue Q4"
//    are close in embedding space but must not answer each other.

// MARK: - Key

/// Exact cache key. Holds the full canonical text instead of a hash, because
/// a collision would deliver the answer to someone else's question.
public struct CacheKey: Hashable, Sendable {
    public let partition: String
    public let model: String
    public let prompt: String
    public let temperature: Double?
    public let maxTokens: Int?

    /// Builds the key from the already masked request. Roles are part of the
    /// text, so `system:"a" user:"b"` and `user:"a\nb"` differ. The separator
    /// control characters cannot occur in the content: the injection stage
    /// strips C0 controls (except tab and newline) before the key is built.
    public init(partition: String, request: ChatRequest) {
        self.partition = partition
        self.model = request.model
        self.temperature = request.temperature
        self.maxTokens = request.maxTokens
        self.prompt = request.messages
            .map { "\($0.role.rawValue)\u{1F}\($0.content)" }
            .joined(separator: "\u{1E}")
    }

    /// Memberwise, for restoring from a snapshot that holds only the
    /// canonical text.
    public init(partition: String, model: String, prompt: String,
                temperature: Double?, maxTokens: Int?) {
        self.partition = partition
        self.model = model
        self.prompt = prompt
        self.temperature = temperature
        self.maxTokens = maxTokens
    }
}

// MARK: - Entities

/// Numbers, placeholders and proper names of a request, the guard against
/// false semantic hits.
public struct EntitySignature: Hashable, Sendable {
    public let terms: Set<String>

    public init(terms: Set<String>) { self.terms = terms }

    /// Collects placeholders (`[Person-1]`), anything containing a digit
    /// (Q3, 2026, 42) and capitalized words minus function words.
    ///
    /// Capitalized words keep "revenue North" and "revenue South" apart. In
    /// German every noun is capitalized, which makes the guard strict. That
    /// is the right direction: a missed hit costs a model call, a false hit
    /// delivers a wrong answer.
    public static func of(_ text: String) -> EntitySignature {
        let range = NSRange(text.startIndex..., in: text)
        var terms = Set<String>()
        for match in entityRegex.matches(in: text, range: range) {
            guard let bounds = Range(match.range, in: text) else { continue }
            let term = String(text[bounds]).lowercased()
            guard !functionWords.contains(term) else { continue }
            terms.insert(term)
        }
        return EntitySignature(terms: terms)
    }

    /// Order matters: the digit alternative precedes the capitalized-word
    /// alternative, which would otherwise match only "Win" in "Win11".
    private static let entityRegex = try! NSRegularExpression(
        pattern: #"\[[A-Za-z]+-\d+\]|[\p{L}]*\d[\p{L}\d]*|\p{Lu}[\p{L}]+"#)

    /// Words that are capitalized only at the start of a sentence and name no
    /// entity. Without the list, "What is Routing?" and "Explain Routing"
    /// would get different signatures. German and English only; other
    /// languages need their own lists.
    static let functionWords: Set<String> = [
        // German: question words, imperatives, articles, pronouns
        "was", "wie", "warum", "wieso", "weshalb", "wer", "wen", "wem", "wann",
        "wo", "woher", "wohin", "welche", "welcher", "welches", "welchen", "welchem",
        "bitte", "erklaere", "erkläre", "erklaer", "erklär", "nenne", "nenn",
        "zeige", "zeig", "gib", "sage", "sag", "schreibe", "schreib", "fasse",
        "fass", "liste", "beschreibe", "beschreib", "vergleiche", "vergleich",
        "kann", "kannst", "koennen", "können", "koennte", "könnte", "soll",
        "sollst", "ist", "sind", "war", "waren", "hat", "haben", "gibt",
        "der", "die", "das", "den", "dem", "des", "ein", "eine", "einer",
        "eines", "einem", "einen", "und", "oder", "aber", "auch", "nicht",
        "kein", "keine", "ich", "du", "er", "sie", "es", "wir", "ihr", "mir",
        "mich", "dir", "dich", "uns", "euch", "man",
        "in", "an", "auf", "fuer", "für", "mit", "von", "zu", "bei", "aus",
        "ueber", "über", "unter", "nach", "vor", "ohne", "durch",
        // English
        "what", "how", "why", "who", "whom", "when", "where", "which",
        "please", "explain", "tell", "show", "give", "describe", "list",
        "write", "summarize", "summarise", "compare",
        "can", "could", "would", "should", "do", "does", "did", "have", "has",
        "is", "are", "were", "be",
        "the", "a", "an", "and", "or", "but", "not", "no",
        "i", "you", "he", "she", "it", "we", "they", "me", "us", "them",
        "on", "at", "for", "with", "from", "to", "by", "about", "of",
    ]
}

// MARK: - Operating parameters

public struct SemanticCachePolicy: Sendable, Equatable {
    /// Off by default (opt-in).
    public var enabled: Bool
    /// Lifetime of an entry in seconds.
    public var timeToLive: TimeInterval
    /// Global cap; beyond it the least recently used entry is evicted.
    public var maxEntries: Int
    /// Cap per partition, `0` for none. Without it a tenant that writes a
    /// lot evicts everyone else's entries (an availability problem, not a
    /// data leak).
    public var maxEntriesPerPartition: Int
    /// Minimum cosine similarity for a semantic hit. Deliberately high: a
    /// false hit is a wrong answer.
    public var similarityThreshold: Double
    /// Requests above this temperature are not cached: the caller asked for
    /// variance.
    public var maxTemperature: Double
    /// Consecutive embedder failures that switch off the semantic stage.
    /// Otherwise a hanging embedder would cost every cacheable request its
    /// timeout before the miss.
    public var embedderFailureThreshold: Int
    /// Seconds the semantic stage then stays off. Exact hits keep working.
    public var embedderCooldown: TimeInterval

    public init(enabled: Bool = false,
                timeToLive: TimeInterval = 3600,
                maxEntries: Int = 1000,
                maxEntriesPerPartition: Int = 200,
                similarityThreshold: Double = 0.95,
                maxTemperature: Double = 0.3,
                embedderFailureThreshold: Int = 3,
                embedderCooldown: TimeInterval = 30) {
        self.enabled = enabled
        self.timeToLive = timeToLive
        self.maxEntries = maxEntries
        self.maxEntriesPerPartition = maxEntriesPerPartition
        self.similarityThreshold = similarityThreshold
        self.maxTemperature = maxTemperature
        self.embedderFailureThreshold = embedderFailureThreshold
        self.embedderCooldown = embedderCooldown
    }

    public static let standard = SemanticCachePolicy()
    /// Enabled with the default values.
    public static let on = SemanticCachePolicy(enabled: true)
}

// MARK: - Cacheability

public enum CacheEligibility {

    /// Decides whether a request may use the cache. Excluded are:
    ///
    ///   - Tool messages: the content is valid for that one tool run only.
    ///   - High temperature: variance was requested. A request without a
    ///     temperature counts as cacheable.
    ///   - Time references: "what is today" has a different answer tomorrow.
    public static func isCacheable(_ request: ChatRequest,
                                   policy: SemanticCachePolicy) -> Bool {
        guard policy.enabled else { return false }
        if request.messages.contains(where: { $0.role == .tool }) { return false }
        // A tool call is a side effect in the making; replaying one from the
        // cache would be wrong even when the text matches.
        if request.tools?.isEmpty == false { return false }
        if request.messages.contains(where: { $0.toolCalls?.isEmpty == false }) { return false }
        if let temperature = request.temperature, temperature > policy.maxTemperature {
            return false
        }
        if request.messages.contains(where: { hasTimeReference($0.content) }) { return false }
        return true
    }

    static func hasTimeReference(_ text: String) -> Bool {
        let range = NSRange(text.startIndex..., in: text)
        return timeRegex.firstMatch(in: text, range: range) != nil
    }

    /// German and English time references; other languages need their own
    /// patterns.
    private static let timeRegex = try! NSRegularExpression(
        pattern: #"\b(heute|jetzt|gerade|aktuell|aktuelle[nrs]?|derzeit|momentan|"#
            + #"gestern|morgen|soeben|neueste[nrs]?|letzte[nrs]?\s+(woche|monat|jahr)|"#
            + #"diese[nrs]?\s+(woche|monat|jahr)|"#
            + #"today|now|currently|current|latest|recent|yesterday|tomorrow|"#
            + #"this\s+(week|month|year)|right\s+now)\b"#,
        options: [.caseInsensitive])
}

// MARK: - Cache

public actor SemanticCache {

    struct Entry {
        let key: CacheKey
        /// Masked. See invariant 2 in the file header.
        let response: ChatResponse
        let embedding: [Double]?
        let entities: EntitySignature
        let storedAt: Date
        var lastUsed: UInt64
    }

    /// How a hit came about, for metrics and tests.
    public enum HitKind: String, Sendable {
        case exact
        case semantic
    }

    public struct Hit: Sendable {
        /// Masked; the caller unmasks it with its own session.
        public let response: ChatResponse
        public let kind: HitKind
    }

    /// `nonisolated` because it is immutable: the pipeline reads it without
    /// an actor hop.
    public nonisolated let policy: SemanticCachePolicy
    private var entries: [CacheKey: Entry] = [:]
    private var clock: UInt64 = 0
    private var stats = CacheStatistics()

    public init(policy: SemanticCachePolicy = .on) {
        self.policy = policy
    }

    public func count() -> Int { entries.count }

    /// Number of entries in a partition, for operations and quota tests.
    public func count(partition: String) -> Int {
        entries.keys.filter { $0.partition == partition }.count
    }

    /// Checks cacheability against the cache's own policy.
    public nonisolated func isCacheable(_ request: ChatRequest) -> Bool {
        CacheEligibility.isCacheable(request, policy: policy)
    }

    // MARK: Lookup

    /// Looks up a response in two stages: exact first, then semantic.
    ///
    /// - Parameters:
    ///   - embedding: Vector of the request; `nil` skips the semantic stage.
    ///   - entities: Signature of the request; must match for a semantic hit.
    public func lookup(key: CacheKey,
                       embedding: [Double]?,
                       entities: EntitySignature,
                       now: Date = Date()) -> Hit? {
        guard policy.enabled else { return nil }
        expire(now: now)
        stats.lookups += 1

        // Stage 1, exact. The key contains the partition, so the hit stays in it.
        if let entry = entries[key] {
            clock += 1
            entries[key]?.lastUsed = clock
            stats.exactHits += 1
            return Hit(response: entry.response, kind: .exact)
        }

        // Stage 2, semantic. Same partition and same model only: another
        // model answers the same question differently.
        guard let embedding else { stats.misses += 1; return nil }
        var best: (key: CacheKey, entry: Entry, score: Double)?
        for (candidateKey, entry) in entries
        where candidateKey.partition == key.partition && candidateKey.model == key.model {
            // Entity guard first: it overrides any similarity score.
            guard entry.entities == entities else { continue }
            guard let candidateVector = entry.embedding,
                  let score = VectorMath.cosineSimilarity(embedding, candidateVector),
                  score >= policy.similarityThreshold else { continue }
            if best == nil || score > best!.score {
                best = (candidateKey, entry, score)
            }
        }
        guard let winner = best else { stats.misses += 1; return nil }
        clock += 1
        entries[winner.key]?.lastUsed = clock
        stats.semanticHits += 1
        return Hit(response: winner.entry.response, kind: .semantic)
    }

    // MARK: Store

    /// Stores a masked response. The caller must ensure `maskedResponse`
    /// still carries placeholders; an unmasked entry would leak PII between
    /// users of the same partition.
    public func store(key: CacheKey,
                      maskedResponse: ChatResponse,
                      embedding: [Double]?,
                      entities: EntitySignature,
                      now: Date = Date()) {
        guard policy.enabled else { return }
        // An empty response is a failure, not a result.
        guard !maskedResponse.content.isEmpty else { return }

        expire(now: now)
        clock += 1
        entries[key] = Entry(key: key, response: maskedResponse, embedding: embedding,
                             entities: entities, storedAt: now, lastUsed: clock)
        stats.stores += 1
        evictIfNeeded(partition: key.partition)
    }

    // MARK: - Invalidation
    //
    // When the model or its knowledge changes (new model version, reloaded
    // knowledge base, revoked tenant permission), entries are wrong rather
    // than expired, and the TTL does not help.

    public func removeAll() {
        stats.invalidations += entries.count
        entries.removeAll()
    }

    /// Drops a partition, e.g. after a tenant lost a permission.
    @discardableResult
    public func invalidate(partition: String) -> Int {
        remove { $0.partition == partition }
    }

    /// Drops all entries of a model, e.g. after a model version change.
    @discardableResult
    public func invalidate(model: String) -> Int {
        remove { $0.model == model }
    }

    @discardableResult
    public func invalidate(partition: String, model: String) -> Int {
        remove { $0.partition == partition && $0.model == model }
    }

    private func remove(where predicate: (CacheKey) -> Bool) -> Int {
        let doomed = entries.keys.filter(predicate)
        for key in doomed { entries.removeValue(forKey: key) }
        stats.invalidations += doomed.count
        return doomed.count
    }

    // MARK: - Metrics

    /// Current counters; the hit rate shows whether the cache is worth its cost.
    public func statistics() -> CacheStatistics { stats }

    public func resetStatistics() { stats = CacheStatistics() }

    // MARK: - Persistence extension point
    //
    // The cache itself stays in memory; storage location, encryption and
    // retention are the operator's decisions. Before writing `snapshot()` to
    // disk, note that entries carry placeholders only if a PII stage is
    // configured. Without one they are raw model responses, so a snapshot
    // needs the same care as the quarantine: retention and access control.

    /// Snapshot of all entries, including the vectors, so that a restored
    /// cache can serve semantic hits right away.
    public func snapshot() -> CacheSnapshot {
        CacheSnapshot(entries: entries.values.map {
            CacheSnapshot.Item(partition: $0.key.partition, model: $0.key.model,
                               prompt: $0.key.prompt, temperature: $0.key.temperature,
                               maxTokens: $0.key.maxTokens, response: $0.response,
                               embedding: $0.embedding, entities: Array($0.entities.terms),
                               storedAt: $0.storedAt)
        })
    }

    /// Loads a snapshot. Expired entries are dropped, not revived with a new
    /// date, so a restart does not extend any TTL.
    ///
    /// - Returns: Number of entries taken over.
    @discardableResult
    public func restore(_ snapshot: CacheSnapshot, now: Date = Date()) -> Int {
        var taken = 0
        for item in snapshot.entries {
            if policy.timeToLive > 0,
               now.timeIntervalSince(item.storedAt) > policy.timeToLive { continue }
            let key = CacheKey(partition: item.partition, model: item.model,
                               prompt: item.prompt, temperature: item.temperature,
                               maxTokens: item.maxTokens)
            clock += 1
            entries[key] = Entry(key: key, response: item.response, embedding: item.embedding,
                                 entities: EntitySignature(terms: Set(item.entities)),
                                 storedAt: item.storedAt, lastUsed: clock)
            taken += 1
        }
        evictIfNeeded(partition: nil)
        return taken
    }

    // MARK: Eviction

    private func expire(now: Date) {
        guard policy.timeToLive > 0 else { return }
        let before = entries.count
        entries = entries.filter { now.timeIntervalSince($0.value.storedAt) <= policy.timeToLive }
        stats.expirations += before - entries.count
    }

    /// Evicts least recently used entries until both limits hold. The
    /// partition limit comes first, so that a partition over its quota cannot
    /// push out other partitions' entries through the global cap.
    private func evictIfNeeded(partition: String?) {
        if let partition, policy.maxEntriesPerPartition > 0 {
            evict(limit: policy.maxEntriesPerPartition) { $0.partition == partition }
        }
        guard policy.maxEntries > 0 else {
            stats.evictions += entries.count
            entries.removeAll()
            return
        }
        evict(limit: policy.maxEntries) { _ in true }
    }

    private func evict(limit: Int, scope: (CacheKey) -> Bool) {
        var inScope = entries.filter { scope($0.key) }
        while inScope.count > limit {
            guard let oldest = inScope.min(by: { $0.value.lastUsed < $1.value.lastUsed })?.key else {
                return
            }
            inScope.removeValue(forKey: oldest)
            entries.removeValue(forKey: oldest)
            stats.evictions += 1
        }
    }
}

// MARK: - Counters

/// Counters only, no content: a metric that carries prompts is a leak.
public struct CacheStatistics: Sendable, Equatable, Codable {
    public var lookups = 0
    public var exactHits = 0
    public var semanticHits = 0
    public var misses = 0
    public var stores = 0
    public var evictions = 0
    public var expirations = 0
    public var invalidations = 0

    public init() {}

    public var hits: Int { exactHits + semanticHits }

    /// Share of lookups answered without a model call, `nil` if there were none.
    public var hitRate: Double? {
        guard lookups > 0 else { return nil }
        return Double(hits) / Double(lookups)
    }
}

// MARK: - Snapshot

/// Serializable contents of the cache. Read the persistence note at
/// `SemanticCache.snapshot()` before writing it to disk.
public struct CacheSnapshot: Sendable, Codable {
    public struct Item: Sendable, Codable {
        public let partition: String
        public let model: String
        public let prompt: String
        public let temperature: Double?
        public let maxTokens: Int?
        public let response: ChatResponse
        public let embedding: [Double]?
        public let entities: [String]
        public let storedAt: Date

        public init(partition: String, model: String, prompt: String, temperature: Double?,
                    maxTokens: Int?, response: ChatResponse, embedding: [Double]?,
                    entities: [String], storedAt: Date) {
            self.partition = partition
            self.model = model
            self.prompt = prompt
            self.temperature = temperature
            self.maxTokens = maxTokens
            self.response = response
            self.embedding = embedding
            self.entities = entities
            self.storedAt = storedAt
        }
    }

    public let entries: [Item]

    public init(entries: [Item]) { self.entries = entries }
}
