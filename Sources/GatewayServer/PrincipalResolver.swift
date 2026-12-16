// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Identity resolution
//
// `Principal.cachePartition` is derived from tenant and scopes, so identity is
// an access boundary: a caller who could set the `x-gateway-*` identity
// headers freely could read another partition's cached responses.
//
// Unproven claims are therefore not trusted. The default resolver ignores the
// headers and runs every request as `Principal.anonymous` in one partition.
// To separate tenants, configure `SharedSecretPrincipalResolver` or a custom
// resolver (signed tokens need a real crypto library, none is built here).

public enum PrincipalResolution: Sendable, Equatable {
    /// Identity claimed and proven.
    case identified(Principal)
    /// No identity claimed.
    case anonymous
    /// Identity claimed but not proven; results in a 401.
    case rejected(String)
}

public protocol PrincipalResolver: Sendable {
    func resolve(_ request: HTTPRequest) -> PrincipalResolution
}

// MARK: - Default: claims are ignored

/// The safe default: ignores every identity claim and returns `.anonymous`.
/// Claims are disregarded rather than rejected; with a single partition a
/// caller has nothing to choose.
public struct AnonymousPrincipalResolver: PrincipalResolver {
    public init() {}
    public func resolve(_ request: HTTPRequest) -> PrincipalResolution { .anonymous }
}

// MARK: - Shared secret

/// Trusts the identity headers only if the request carries an agreed secret.
///
/// Meant for an identity stage in front of the gateway that alone knows the
/// secret: the gateway verifies that the claim comes from that stage, not the
/// identity itself. A static secret cannot expire and is not bound to a
/// request; where that matters, implement `PrincipalResolver` with signed
/// tokens.
public struct SharedSecretPrincipalResolver: PrincipalResolver {

    /// Header expected to carry the secret.
    public static let secretHeader = "x-gateway-auth"

    private let secret: String
    private let allowAnonymous: Bool

    /// - Parameters:
    ///   - secret: The agreed secret. Must not be empty: an empty secret
    ///     would be matched by an empty header value.
    ///   - allowAnonymous: `true` lets requests without identity headers pass
    ///     as `.anonymous`; `false` requires a valid secret on every request.
    public init?(secret: String, allowAnonymous: Bool = true) {
        guard !secret.isEmpty else { return nil }
        self.secret = secret
        self.allowAnonymous = allowAnonymous
    }

    public func resolve(_ request: HTTPRequest) -> PrincipalResolution {
        let claimsIdentity = request.header(Self.subjectHeader) != nil
            || request.header(Self.tenantHeader) != nil
            || request.header(Self.scopesHeader) != nil

        let presented = request.header(Self.secretHeader)
        let authenticated = presented.map { Self.constantTimeEquals($0, secret) } ?? false

        guard authenticated else {
            // A claim without proof is rejected, not silently downgraded to
            // anonymous, which would serve the call from a different partition.
            if claimsIdentity { return .rejected("identity claimed without valid credential") }
            return allowAnonymous ? .anonymous : .rejected("missing credential")
        }
        guard claimsIdentity else { return .anonymous }

        return .identified(Principal(
            subject: request.header(Self.subjectHeader) ?? Principal.anonymous.subject,
            tenant: request.header(Self.tenantHeader),
            scopes: Self.scopes(from: request.header(Self.scopesHeader))))
    }

    // MARK: - Header names

    public static let subjectHeader = "x-gateway-subject"
    public static let tenantHeader = "x-gateway-tenant"
    public static let scopesHeader = "x-gateway-scopes"

    static func scopes(from raw: String?) -> Set<String> {
        Set((raw ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty })
    }

    /// Compares over the full length. An early exit would reveal through
    /// timing how many leading characters match.
    static func constantTimeEquals(_ lhs: String, _ rhs: String) -> Bool {
        let a = Array(lhs.utf8)
        let b = Array(rhs.utf8)
        // The length is not secret but is mixed in, so a prefix is no match.
        var difference = a.count ^ b.count
        for index in 0..<max(a.count, b.count) {
            let left = index < a.count ? Int(a[index]) : 0
            let right = index < b.count ? Int(b[index]) : 0
            difference |= left ^ right
        }
        return difference == 0
    }
}
