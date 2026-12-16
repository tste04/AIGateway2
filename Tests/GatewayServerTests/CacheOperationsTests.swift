// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
@testable import GatewayServer

// MARK: - Cache operations: hit rate, eviction, invalidation, snapshot
//
// `await` always sits in a local binding, never inside an `XCTAssert…` call:
// the assertion argument is an autoclosure, which cannot await.

final class CacheOperationsTests: XCTestCase {

    private func key(_ partition: String, _ prompt: String,
                     model: String = "m") -> CacheKey {
        CacheKey(partition: partition, model: model, prompt: prompt,
                 temperature: nil, maxTokens: nil)
    }

    private func fill(_ cache: SemanticCache, _ key: CacheKey, content: String = "antwort") async {
        await cache.store(key: key, maskedResponse: ChatResponse(model: key.model, content: content),
                          embedding: nil, entities: EntitySignature(terms: []))
    }

    private func lookup(_ cache: SemanticCache, _ key: CacheKey) async -> SemanticCache.Hit? {
        await cache.lookup(key: key, embedding: nil, entities: EntitySignature(terms: []))
    }

    // MARK: Hit rate

    func testHitRateCountsWhatItSays() async {
        let cache = SemanticCache(policy: .on)
        await fill(cache, key("p", "eins"))

        _ = await lookup(cache, key("p", "eins"))     // hit
        _ = await lookup(cache, key("p", "zwei"))     // miss
        _ = await lookup(cache, key("p", "eins"))     // hit

        let stats = await cache.statistics()
        XCTAssertEqual(stats.lookups, 3)
        XCTAssertEqual(stats.exactHits, 2)
        XCTAssertEqual(stats.misses, 1)
        XCTAssertEqual(stats.stores, 1)
        XCTAssertEqual(stats.hitRate ?? 0, 2.0 / 3.0, accuracy: 0.0001)
    }

    func testHitRateIsNilWithoutLookups() {
        // 0 % would be a claim about lookups that never happened.
        XCTAssertNil(CacheStatistics().hitRate)
    }

    func testStatisticsCarryNoContent() async {
        // A metric that carries prompts is a leak, so the encoded statistics must
        // contain no content.
        let cache = SemanticCache(policy: .on)
        await fill(cache, key("p", "geheime frage"), content: "geheime antwort")
        _ = await lookup(cache, key("p", "geheime frage"))

        let stats = await cache.statistics()
        let data = try! JSONEncoder().encode(stats)
        let text = String(data: data, encoding: .utf8) ?? ""
        XCTAssertFalse(text.contains("geheime"))
    }

    // MARK: Eviction per partition

    func testOnePartitionCannotEvictAnother() async {
        // Noisy neighbor: heavy writes by one partition must not evict the
        // entries of the others.
        let cache = SemanticCache(policy: SemanticCachePolicy(
            enabled: true, maxEntries: 100, maxEntriesPerPartition: 2))

        await fill(cache, key("ruhig", "frage"))
        for index in 0..<50 {
            await fill(cache, key("laut", "frage-\(index)"))
        }

        let quiet = await lookup(cache, key("ruhig", "frage"))
        let loud = await cache.count(partition: "laut")
        XCTAssertNotNil(quiet, "the quiet tenant keeps its entry")
        XCTAssertEqual(loud, 2, "the loud tenant stays within its quota")
    }

    func testGlobalCapStillHolds() async {
        let cache = SemanticCache(policy: SemanticCachePolicy(
            enabled: true, maxEntries: 3, maxEntriesPerPartition: 0))
        for index in 0..<10 {
            await fill(cache, key("p-\(index)", "frage"))
        }
        let total = await cache.count()
        XCTAssertEqual(total, 3)
    }

    func testEvictionIsCounted() async {
        let cache = SemanticCache(policy: SemanticCachePolicy(
            enabled: true, maxEntries: 2, maxEntriesPerPartition: 0))
        for index in 0..<5 { await fill(cache, key("p", "frage-\(index)")) }
        let stats = await cache.statistics()
        XCTAssertEqual(stats.evictions, 3)
    }

    // MARK: Invalidation

    func testInvalidatingAPartitionLeavesOthersAlone() async {
        // Covers a tenant losing its permission. The TTL cannot handle that: it
        // measures time and does not react to an event.
        let cache = SemanticCache(policy: .on)
        await fill(cache, key("a", "frage"))
        await fill(cache, key("b", "frage"))

        let removed = await cache.invalidate(partition: "a")
        let gone = await lookup(cache, key("a", "frage"))
        let kept = await lookup(cache, key("b", "frage"))

        XCTAssertEqual(removed, 1)
        XCTAssertNil(gone)
        XCTAssertNotNil(kept)
    }

    func testInvalidatingAModelLeavesOthersAlone() async {
        // Answers of a replaced model are not stale, they are from another model.
        let cache = SemanticCache(policy: .on)
        await fill(cache, key("p", "frage", model: "alt"))
        await fill(cache, key("p", "frage", model: "neu"))

        let removed = await cache.invalidate(model: "alt")
        let gone = await lookup(cache, key("p", "frage", model: "alt"))
        let kept = await lookup(cache, key("p", "frage", model: "neu"))

        XCTAssertEqual(removed, 1)
        XCTAssertNil(gone)
        XCTAssertNotNil(kept)
    }

    func testInvalidatingBothNarrowsFurther() async {
        let cache = SemanticCache(policy: .on)
        await fill(cache, key("a", "frage", model: "x"))
        await fill(cache, key("a", "frage", model: "y"))
        await fill(cache, key("b", "frage", model: "x"))

        let removed = await cache.invalidate(partition: "a", model: "x")
        let remaining = await cache.count()
        XCTAssertEqual(removed, 1)
        XCTAssertEqual(remaining, 2)
    }

    // MARK: Snapshot

    func testSnapshotRoundTripsIncludingVectors() async {
        let cache = SemanticCache(policy: .on)
        await cache.store(key: key("p", "frage"),
                          maskedResponse: ChatResponse(model: "m", content: "[Person-1] ok"),
                          embedding: [0.1, 0.9],
                          entities: EntitySignature(terms: ["q3"]))

        // Through JSON, because serialization is the purpose of a snapshot.
        let snapshot = await cache.snapshot()
        let coded = try! JSONDecoder().decode(
            CacheSnapshot.self, from: try! JSONEncoder().encode(snapshot))

        let restored = SemanticCache(policy: .on)
        let taken = await restored.restore(coded)
        let hit = await lookup(restored, key("p", "frage"))

        XCTAssertEqual(taken, 1)
        XCTAssertEqual(hit?.response.content, "[Person-1] ok")
        XCTAssertEqual(hit?.kind, .exact)
    }

    func testRestoreDropsExpiredEntriesInsteadOfReviving() async {
        // Otherwise every restart would extend every TTL.
        let stale = CacheSnapshot(entries: [CacheSnapshot.Item(
            partition: "p", model: "m", prompt: "frage", temperature: nil, maxTokens: nil,
            response: ChatResponse(model: "m", content: "alt"), embedding: nil,
            entities: [], storedAt: Date(timeIntervalSinceNow: -7200))])

        let cache = SemanticCache(policy: SemanticCachePolicy(enabled: true, timeToLive: 3600))
        let taken = await cache.restore(stale)
        let count = await cache.count()
        XCTAssertEqual(taken, 0)
        XCTAssertEqual(count, 0)
    }

    func testRestoreRespectsTheCap() async {
        let items = (0..<10).map { index in
            CacheSnapshot.Item(partition: "p", model: "m", prompt: "frage-\(index)",
                               temperature: nil, maxTokens: nil,
                               response: ChatResponse(model: "m", content: "x"),
                               embedding: nil, entities: [], storedAt: Date())
        }
        let cache = SemanticCache(policy: SemanticCachePolicy(
            enabled: true, maxEntries: 4, maxEntriesPerPartition: 0))
        _ = await cache.restore(CacheSnapshot(entries: items))
        let count = await cache.count()
        XCTAssertEqual(count, 4)
    }
}

// MARK: - Pipeline passes statistics and invalidation through

final class PipelineCacheControlTests: XCTestCase {

    func testStatisticsAreNilWithoutACache() async {
        // No cache and a cache without hits are different statements.
        let pipeline = GatewayPipeline(policy: .standard)
        let stats = await pipeline.cacheStatistics()
        XCTAssertNil(stats)
    }

    func testInvalidationReachesTheCache() async {
        let cache = SemanticCache(policy: .on)
        await cache.store(key: CacheKey(partition: "-|", model: "m", prompt: "x",
                                        temperature: nil, maxTokens: nil),
                          maskedResponse: ChatResponse(model: "m", content: "a"),
                          embedding: nil, entities: EntitySignature(terms: []))

        var policy = GatewayPolicy.standard
        policy.stageBudgetMilliseconds = 10_000
        let pipeline = GatewayPipeline(policy: policy, cache: cache)

        let removed = await pipeline.invalidateCache(partition: "-|")
        let remaining = await cache.count()
        XCTAssertEqual(removed, 1)
        XCTAssertEqual(remaining, 0)
    }
}
