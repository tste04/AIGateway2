// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Rate guard
//
// Token bucket per caller. It runs in `GatewayService` between identity
// resolution and the firewall stages, so a rejected request costs no scanning.
//
// Buckets are keyed by subject, not by cache partition: a partition is shared
// by callers with equal permissions, a quota must not be. With the default
// `AnonymousPrincipalResolver` every caller is "anonymous" and the guard acts
// as one global limit.

public struct RateLimitPolicy: Sendable, Equatable {
    /// Off by default: a limit that can reject requests is opt-in.
    public var enabled: Bool
    /// Refill rate: this many requests per `interval`.
    public var requestsPerInterval: Int
    public var interval: TimeInterval
    /// Bucket capacity. Real clients send short bursts (a page load fires
    /// several requests at once), which a bucket without headroom would reject.
    public var burst: Int
    /// Upper bound on tracked subjects. The key is caller-controlled, so an
    /// unbounded table would be a memory leak.
    public var maxTrackedSubjects: Int

    public init(enabled: Bool = false,
                requestsPerInterval: Int = 60,
                interval: TimeInterval = 60,
                burst: Int = 10,
                maxTrackedSubjects: Int = 10_000) {
        self.enabled = enabled
        self.requestsPerInterval = requestsPerInterval
        self.interval = interval
        self.burst = burst
        self.maxTrackedSubjects = maxTrackedSubjects
    }

    public static let standard = RateLimitPolicy()
    /// Enabled with the default values.
    public static let on = RateLimitPolicy(enabled: true)

    var refillPerSecond: Double {
        guard interval > 0 else { return 0 }
        return Double(requestsPerInterval) / interval
    }
}

public enum RateVerdict: Sendable, Equatable {
    case allowed
    /// `retryAfter` is the wait in seconds, normally the time until the next
    /// token at the refill rate.
    case limited(retryAfter: TimeInterval)
}

/// Token bucket per caller.
public actor RateGuard {

    /// `tokens` is fractional: with whole tokens a client just below the
    /// rate would never regain one.
    private struct Bucket {
        var tokens: Double
        var updatedAt: Date
    }

    /// `nonisolated` because it is immutable: callers read `enabled` without
    /// entering the actor.
    public nonisolated let policy: RateLimitPolicy
    private var buckets: [String: Bucket] = [:]

    public init(policy: RateLimitPolicy = .on) {
        self.policy = policy
    }

    public func count() -> Int { buckets.count }

    /// Bucket key of a caller. Includes the tenant because two tenants may
    /// assign the same subject.
    public static func key(for principal: Principal) -> String {
        "\(principal.tenant ?? "-")|\(principal.subject)"
    }

    /// Decides whether this request may run. `.allowed` consumes a token:
    /// this is the booking itself, not a query.
    public func admit(_ principal: Principal, now: Date = Date()) -> RateVerdict {
        guard policy.enabled else { return .allowed }
        let id = Self.key(for: principal)
        let capacity = Double(max(policy.burst, 1))

        var bucket = buckets[id] ?? Bucket(tokens: capacity, updatedAt: now)
        let elapsed = max(0, now.timeIntervalSince(bucket.updatedAt))
        bucket.tokens = min(capacity, bucket.tokens + elapsed * policy.refillPerSecond)
        bucket.updatedAt = now

        guard bucket.tokens >= 1 else {
            buckets[id] = bucket
            return .limited(retryAfter: retryAfter(missing: 1 - bucket.tokens))
        }

        // New caller while the table is full: evict first and reject if that
        // frees nothing (see `makeRoom`).
        if buckets[id] == nil, buckets.count >= policy.maxTrackedSubjects, !makeRoom(capacity: capacity) {
            return .limited(retryAfter: policy.interval)
        }

        bucket.tokens -= 1
        buckets[id] = bucket
        return .allowed
    }

    /// Forgets a caller (for tests and operations).
    public func forget(_ principal: Principal) {
        buckets.removeValue(forKey: Self.key(for: principal))
    }

    public func removeAll() { buckets.removeAll() }

    /// Evicts full buckets only. A full bucket carries the same information
    /// as no bucket, while a partly used one is the memory of the throttling:
    /// evicting it would let a caller flood the table with subject names
    /// until its own bucket comes back full.
    ///
    /// Returns `false` if nothing can be evicted; the new caller is then
    /// rejected (fail closed).
    private func makeRoom(capacity: Double) -> Bool {
        let full = buckets.filter { $0.value.tokens >= capacity }.map(\.key)
        guard !full.isEmpty else { return false }
        for key in full { buckets.removeValue(forKey: key) }
        return true
    }

    private func retryAfter(missing tokens: Double) -> TimeInterval {
        let rate = policy.refillPerSecond
        guard rate > 0 else { return policy.interval }
        // Rounded up to whole seconds: `Retry-After` carries no fractions in
        // HTTP, and rounding down would send the client into another rejection.
        return max(1, (tokens / rate).rounded(.up))
    }

    // MARK: - Stable rule ID
    //
    // Part of the GW family: guards that look at the shape of a request, not
    // at its content. Changing the ID breaks suppressions and SIEM rules.

    public static let ruleRateLimited: RuleID = "GW-004"

    /// Finding for the rejected request, so that throttling takes the same
    /// payload-free audit path as every other rejection. Weight 1.0: the
    /// guard decides, it does not score a risk.
    public static func finding(retryAfter: TimeInterval) -> Finding {
        Finding(ruleID: ruleRateLimited, category: .anomaly, severity: .medium, weight: 1.0,
                message: "rate limit exceeded, retry after \(Int(retryAfter))s")
    }
}
