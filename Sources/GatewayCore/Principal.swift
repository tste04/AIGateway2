// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation

// MARK: - Caller identity
//
// Produced by identity resolution and passed through the whole pipeline. Used
// for audit attribution, as policy input and, security-critical, to partition
// the semantic cache.

/// The identity of a caller.
public struct Principal: Sendable, Codable, Equatable {
    /// Subject from the identity token (for example OIDC `sub`).
    public let subject: String
    /// `nil` means single-tenant operation.
    public let tenant: String?
    /// Authorization scopes that limit data access.
    public let scopes: Set<String>

    public init(subject: String, tenant: String? = nil, scopes: Set<String> = []) {
        self.subject = subject
        self.tenant = tenant
        self.scopes = scopes
    }

    /// Partition key for the semantic cache.
    ///
    /// A cache keyed by prompt alone would serve one caller's response to a
    /// caller who is not entitled to it. The key is tenant plus scopes, not
    /// `subject`: callers with identical permissions may see the same data
    /// and can share hits. The value is a canonical plaintext key; hashing
    /// for opacity belongs in the storage layer.
    public var cachePartition: String {
        let scopePart = scopes.sorted().joined(separator: ",")
        return "\(tenant ?? "-")|\(scopePart)"
    }

    /// A caller without identity context (local tools, tests).
    public static let anonymous = Principal(subject: "anonymous")
}
