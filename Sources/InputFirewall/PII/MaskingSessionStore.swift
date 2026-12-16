// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Masking round trip for long-running requests
//
// In proxy mode a `MaskingSession` lives on the stack for milliseconds. When an
// agent loop or a human approval sits between masking and unmasking (minutes to
// hours), the session is parked here. See docs/architecture.md.
//
// - In memory only: the mapping is cleartext PII and is never persisted.
// - Loss is visible: a missing mapping yields `nil` and the response goes out
//   with placeholders. No fallback to the global vault, which is not safe
//   across tenants.
// - Access is bound to the partition, not only to the `correlationID`.
// - Two TTLs: a short default and an explicit extension for human approval, so
//   cleartext is not held for hours for every request.

public struct MaskingSessionPolicy: Sendable, Equatable {
    /// Default TTL in seconds, for requests that do not wait for a person.
    public var timeToLive: TimeInterval
    /// TTL in seconds after an explicit extension (human approval path).
    public var extendedTimeToLive: TimeInterval
    /// Upper bound on parked sessions. The response path normally releases every
    /// mapping long before its TTL; the cap keeps a forgotten `close` from
    /// becoming a memory leak of cleartext.
    public var maxSessions: Int

    public init(timeToLive: TimeInterval = 900,
                extendedTimeToLive: TimeInterval = 4 * 3600,
                maxSessions: Int = 10_000) {
        self.timeToLive = timeToLive
        self.extendedTimeToLive = extendedTimeToLive
        self.maxSessions = maxSessions
    }

    public static let standard = MaskingSessionPolicy()
}

public actor MaskingSessionStore {

    private struct Entry {
        let session: MaskingSession
        let partition: String
        var expiresAt: Date
    }

    public nonisolated let policy: MaskingSessionPolicy
    private var entries: [String: Entry] = [:]

    public init(policy: MaskingSessionPolicy = .standard) {
        self.policy = policy
    }

    public func count() -> Int { entries.count }

    // MARK: Park

    /// Parks the mapping of a request. An empty mapping is not stored: there is
    /// nothing to restore.
    public func park(_ session: MaskingSession,
                     correlationID: String,
                     partition: String,
                     now: Date = Date()) {
        guard !session.isEmpty else { return }
        expire(now: now)
        entries[correlationID] = Entry(session: session, partition: partition,
                                       expiresAt: now.addingTimeInterval(policy.timeToLive))
        evictIfNeeded()
    }

    // MARK: Look up

    /// Returns the mapping, or `nil`. Non-consuming, because a response stream
    /// needs the mapping for its whole lifetime; release it with `close`.
    ///
    /// `nil` covers unknown, expired, and foreign partition alike, so a caller
    /// cannot learn whether a `correlationID` exists that belongs to someone
    /// else.
    public func session(correlationID: String,
                        partition: String,
                        now: Date = Date()) -> MaskingSession? {
        guard let entry = entries[correlationID],
              entry.partition == partition,
              entry.expiresAt > now else { return nil }
        return entry.session
    }

    /// Extends the session to the long TTL because the request enters human
    /// approval. Returns `false` if there was nothing left to extend. Explicit
    /// rather than automatic, so that holding cleartext for hours happens at a
    /// call site that is easy to find.
    @discardableResult
    public func extend(correlationID: String,
                       partition: String,
                       now: Date = Date()) -> Bool {
        guard let entry = entries[correlationID],
              entry.partition == partition,
              entry.expiresAt > now else { return false }
        entries[correlationID]?.expiresAt = now.addingTimeInterval(policy.extendedTimeToLive)
        return true
    }

    /// Releases the mapping. This is the normal path once the response is out;
    /// the TTL is only the fallback.
    public func close(correlationID: String, partition: String) {
        guard let entry = entries[correlationID], entry.partition == partition else { return }
        entries.removeValue(forKey: correlationID)
    }

    public func removeAll() { entries.removeAll() }

    // MARK: TTL and cap

    private func expire(now: Date) {
        entries = entries.filter { $0.value.expiresAt > now }
    }

    /// Evicts the entries closest to expiry. A lost entry means placeholders in
    /// the user's response, but unbounded growth of cleartext would be worse.
    private func evictIfNeeded() {
        guard policy.maxSessions > 0 else { entries.removeAll(); return }
        while entries.count > policy.maxSessions {
            guard let soonest = entries.min(by: { $0.value.expiresAt < $1.value.expiresAt })?.key
            else { return }
            entries.removeValue(forKey: soonest)
        }
    }
}
