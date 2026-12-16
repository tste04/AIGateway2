// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
import InputFirewall
@testable import GatewayServer

// MARK: - Placeholders stay within a cache partition
//
// The vault keeps state across requests: tokens are stable and a name learned
// once is recognized later. That state must not cross a partition, or one
// tenant's names would show up in another tenant's requests and responses.

final class PIIPartitionTests: XCTestCase {

    private let tenantA = Principal(subject: "alice", tenant: "a")
    private let tenantB = Principal(subject: "bob", tenant: "b")

    private func pipeline() -> GatewayPipeline {
        var policy = GatewayPolicy.standard
        policy.stageBudgetMilliseconds = 10_000
        return GatewayPipeline(
            pii: PIIGate(policy: .gatewayDefault, baseDirectory: nil),
            policy: policy)
    }

    private func process(_ text: String, as principal: Principal,
                         in pipeline: GatewayPipeline) async -> GatewayPipeline.Outcome {
        await pipeline.process(
            ChatRequest(model: "m", messages: [ChatMessage(role: .user, content: text)]),
            principal: principal)
    }

    func testANameLearnedFromOneTenantIsNotRestoredForAnother() async {
        let pipe = pipeline()
        _ = await process("Bitte Frau Anna Schmidt anrufen.", as: tenantA, in: pipe)

        // The surname alone would be linked to the full name if both tenants
        // shared a vault.
        let text = "Frau Schmidt hat angerufen."
        let outcome = await process(text, as: tenantB, in: pipe)
        let forwarded = outcome.forward?.scannableText ?? ""

        XCTAssertFalse(forwarded.contains("Schmidt"))
        XCTAssertFalse(outcome.session.mapping.values.contains { $0.contains("Anna") },
                       "tenant b must not receive a value that only tenant a sent")
        XCTAssertEqual(outcome.session.unmask(forwarded), text)
    }

    func testANameLearnedFromOneTenantIsNotMaskedForAnother() async {
        let pipe = pipeline()
        _ = await process("Frau Dr. Zylinski kommt morgen.", as: tenantA, in: pipe)

        // Without a title or salutation the bare word is only masked if the
        // vault already knows it as a name.
        let outcome = await process("Der Bericht Zylinski liegt vor.", as: tenantB, in: pipe)
        XCTAssertEqual(outcome.forward?.scannableText, "Der Bericht Zylinski liegt vor.")
        XCTAssertTrue(outcome.session.mapping.isEmpty)
    }

    func testEachPartitionCountsItsOwnTokens() async {
        let pipe = pipeline()
        let first = await process("Frau Dr. Zylinski kommt morgen.", as: tenantA, in: pipe)
        let second = await process("Frau Dr. Okonkwo kommt morgen.", as: tenantB, in: pipe)

        XCTAssertTrue(first.forward?.scannableText.contains("[Person-1]") ?? false)
        XCTAssertTrue(second.forward?.scannableText.contains("[Person-1]") ?? false,
                      "a token number must not reveal how many names other tenants sent")
    }

    func testTokensStayStableWithinAPartition() async {
        let pipe = pipeline()
        let sameTenant = Principal(subject: "carol", tenant: "a")
        let first = await process("Frau Dr. Zylinski kommt morgen.", as: tenantA, in: pipe)
        _ = await process("Frau Dr. Okonkwo kommt morgen.", as: tenantA, in: pipe)
        let again = await process("Frau Dr. Zylinski kommt morgen.", as: sameTenant, in: pipe)

        // The cache key is built from the masked text, so a repeated request
        // has to produce the same placeholders.
        XCTAssertEqual(first.forward?.scannableText, again.forward?.scannableText)
    }

    func testScopesSeparatePartitionsToo() async {
        let pipe = pipeline()
        let reader = Principal(subject: "alice", tenant: "a", scopes: ["read"])
        let admin = Principal(subject: "alice", tenant: "a", scopes: ["admin"])
        _ = await process("Bitte Frau Anna Schmidt anrufen.", as: admin, in: pipe)
        let outcome = await process("Frau Schmidt hat angerufen.", as: reader, in: pipe)
        XCTAssertFalse(outcome.session.mapping.values.contains { $0.contains("Anna") })
    }
}
