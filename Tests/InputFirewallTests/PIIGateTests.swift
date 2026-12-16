// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
@testable import InputFirewall

// In-memory vault (`baseDirectory: nil`): no file system, deterministic.
private func makeGate(_ policy: PseudonymizationPolicy = .gatewayDefault) -> PIIGate {
    PIIGate(policy: policy, baseDirectory: nil)
}

/// Returns the token form for an original value.
///
/// The mapping holds two keys per value, the token (`[Person-1]`) and the alias
/// (`Alex A.`), so the response path resolves both. Dictionary order changes
/// with the per-process hash seed, hence the explicit `[Person-` prefix filter.
private func personToken(_ mapping: [String: String], for value: String) -> String? {
    mapping.first { $0.value == value && $0.key.hasPrefix("[Person-") }?.key
}

// MARK: - Masking round trip

final class PIIRoundTripTests: XCTestCase {

    func testPartitionsHaveSeparateVaults() async {
        let gate = makeGate()
        _ = await gate.mask("Frau Anna Schmidt kommt.", partition: "a")
        let other = await gate.mask("Frau Schmidt kommt.", partition: "b")
        XCTAssertFalse(other.session.mapping.values.contains("Anna Schmidt"))

        let same = await gate.mask("Frau Schmidt kommt.", partition: "a")
        XCTAssertTrue(same.session.mapping.values.contains("Anna Schmidt"),
                      "within a partition the surname is linked to the known name")
        let known = await gate.mappings(partition: "b").map(\.value)
        XCTAssertEqual(known, ["Schmidt"])
    }

    func testAGateAroundOnePseudonymizerSharesItsVault() async {
        let gate = PIIGate(pseudonymizer: Pseudonymizer(vault: PseudonymVault(fileURL: nil),
                                                        policy: .gatewayDefault))
        _ = await gate.mask("Frau Anna Schmidt kommt.", partition: "a")
        let other = await gate.mask("Frau Schmidt kommt.", partition: "b")
        XCTAssertTrue(other.session.mapping.values.contains("Anna Schmidt"))
    }

    func testMaskThenUnmaskRestoresOriginal() async {
        let gate = makeGate()
        let original = "Bitte an Frau Anna Schmidt senden, IBAN DE02120300000000202051."
        let out = await gate.mask(original)

        XCTAssertFalse(out.maskedContent.contains("Anna Schmidt"))
        XCTAssertFalse(out.maskedContent.contains("DE02120300000000202051"))
        XCTAssertEqual(out.session.unmask(out.maskedContent), original)
    }

    func testModelAnswerIsUnmasked() async {
        let gate = makeGate()
        let out = await gate.mask("Herr Klaus Mueller hat zugestimmt.")
        let answer = out.session.unmask("Ich habe [Person-1] notiert.")
        XCTAssertEqual(answer, "Ich habe Klaus Mueller notiert.")
    }

    func testUnmaskLeavesUnknownTokensAlone() async {
        let gate = makeGate()
        let out = await gate.mask("Frau Anna Schmidt")
        XCTAssertEqual(out.session.unmask("[Person-99] unbekannt"), "[Person-99] unbekannt")
    }

    func testSessionIsSelfContained() async {
        let gate = makeGate()
        let out = await gate.mask("Herr Klaus Mueller")
        let isolated = MaskingSession(mapping: out.session.mapping)
        XCTAssertEqual(isolated.unmask("[Person-1]"), "Klaus Mueller")
    }

    func testEmptySessionIsIdentity() {
        XCTAssertEqual(MaskingSession.empty.unmask("unveraendert"), "unveraendert")
        XCTAssertTrue(MaskingSession.empty.isEmpty)
    }

    func testDisabledPolicyPassesThrough() async {
        let gate = makeGate(PseudonymizationPolicy(enabled: false))
        let out = await gate.mask("Frau Anna Schmidt, IBAN DE02120300000000202051")
        XCTAssertEqual(out.maskedContent, "Frau Anna Schmidt, IBAN DE02120300000000202051")
        XCTAssertTrue(out.session.isEmpty)
        XCTAssertTrue(out.scan.findings.isEmpty)
    }
}

// MARK: - Detection

final class PIIDetectionTests: XCTestCase {

    func testHonorificPersonIsMaskedButSalutationRemains() async {
        let out = await makeGate().mask("Bitte Herrn Mueller informieren.")
        XCTAssertTrue(out.maskedContent.contains("Herrn"), out.maskedContent)
        XCTAssertFalse(out.maskedContent.contains("Mueller"))
    }

    func testCompanyIsNotAPerson() async {
        let out = await makeGate().mask("Die Acme GmbH hat geliefert.")
        XCTAssertEqual(out.maskedContent, "Die Acme GmbH hat geliefert.")
    }

    func testAmountIsNotMistakenForPostcode() async {
        // Regression: without the unit lookahead, '50000 Euro' is masked as a
        // postcode and city ([Ort-1]).
        let out = await makeGate().mask("Der Streitwert 50000 Euro steht fest.")
        XCTAssertEqual(out.maskedContent, "Der Streitwert 50000 Euro steht fest.")
    }

    func testDateIsNotMistakenForPhone() async {
        let out = await makeGate().mask("Termin am 01.02.2026 bestaetigt.")
        XCTAssertEqual(out.maskedContent, "Termin am 01.02.2026 bestaetigt.")
    }

    func testStopwordDoesNotBecomeSurname() async {
        // 'Herrn Mueller Bescheid' must not yield 'Mueller Bescheid' as a name.
        let out = await makeGate().mask("Herrn Mueller Bescheid geben.")
        XCTAssertTrue(out.maskedContent.contains("Bescheid"), out.maskedContent)
    }

    func testMailAndIbanAreMasked() async {
        let out = await makeGate().mask("Mail a.schmidt@kanzlei.de, IBAN DE02120300000000202051")
        XCTAssertFalse(out.maskedContent.contains("@kanzlei.de"))
        XCTAssertFalse(out.maskedContent.contains("DE02120300000000202051"))
    }

    func testNamesakesGetDistinctTokens() async {
        let gate = makeGate()
        let a = await gate.mask("Frau Anna Schmidt")
        let b = await gate.mask("Herr Bernd Schmidt")
        let tokenA = personToken(a.session.mapping, for: "Anna Schmidt")
        let tokenB = personToken(b.session.mapping, for: "Bernd Schmidt")
        XCTAssertNotNil(tokenA)
        XCTAssertNotNil(tokenB)
        XCTAssertNotEqual(tokenA, tokenB)
    }

    func testSamePersonKeepsStableTokenAcrossCalls() async {
        // Stable tokens keep answers coherent and raise the cache hit rate.
        let gate = makeGate()
        let first = await gate.mask("Frau Anna Schmidt")
        let second = await gate.mask("Anna Schmidt kommt spaeter.")
        XCTAssertTrue(first.maskedContent.contains("[Person-1]"), first.maskedContent)
        XCTAssertTrue(second.maskedContent.contains("[Person-1]"), second.maskedContent)
    }
}

// MARK: - Policy controls

final class PIIPolicyTests: XCTestCase {

    func testAllowlistKeepsTermInClear() async {
        let policy = PseudonymizationPolicy(enabled: true, profile: "standard",
                                            allowlist: ["Anna Schmidt"])
        let out = await makeGate(policy).mask("Frau Anna Schmidt ruft an.")
        XCTAssertTrue(out.maskedContent.contains("Anna Schmidt"))
    }

    func testDenylistMasksArbitraryTerm() async {
        let policy = PseudonymizationPolicy(enabled: true, profile: "standard",
                                            denylist: ["Projekt Nordlicht"])
        let out = await makeGate(policy).mask("Status zu Projekt Nordlicht ist gruen.")
        XCTAssertFalse(out.maskedContent.contains("Nordlicht"))
        XCTAssertTrue(out.scan.findings.contains { $0.ruleID == PseudonymCategory.custom.ruleID })
    }

    func testKeepQueriedEntityLeavesAskedPersonInClear() async {
        let out = await makeGate().mask("Frau Anna Schmidt und Herr Klaus Mueller waren da.",
                                        sparingQuery: "Was ist mit Anna Schmidt?")
        XCTAssertTrue(out.maskedContent.contains("Anna Schmidt"), out.maskedContent)
        XCTAssertFalse(out.maskedContent.contains("Klaus Mueller"), out.maskedContent)
    }

    func testMinimalProfileSkipsPersons() async {
        let policy = PseudonymizationPolicy(enabled: true, profile: "minimal")
        let out = await makeGate(policy).mask("Frau Anna Schmidt, Mail a@b.de")
        XCTAssertTrue(out.maskedContent.contains("Anna Schmidt"))
        XCTAssertFalse(out.maskedContent.contains("a@b.de"))
    }

    func testAliasModeUsesGenericNamesAndStillUnmasks() async {
        let policy = PseudonymizationPolicy(enabled: true, profile: "standard",
                                            categoryModes: ["person": "alias"])
        let out = await makeGate(policy).mask("Frau Anna Schmidt kommt.")
        XCTAssertFalse(out.maskedContent.contains("Anna Schmidt"))
        XCTAssertFalse(out.maskedContent.contains("[Person-"), out.maskedContent)
        XCTAssertEqual(out.session.unmask(out.maskedContent), "Frau Anna Schmidt kommt.")
    }

    func testAliasNameIsDeterministic() {
        XCTAssertEqual(Pseudonymizer.aliasName(forToken: "[Person-1]"), "Alex A.")
        XCTAssertEqual(Pseudonymizer.aliasName(forToken: "[Person-2]"), "Bela B.")
        XCTAssertNil(Pseudonymizer.aliasName(forToken: "[Mail-1]"))
    }
}

// MARK: - Interaction with the gateway policy

final class PIIDispositionTests: XCTestCase {

    func testMaskedContentIsAllowedNotBlocked() async {
        // A PII hit is fixed by masking and is no violation. Otherwise every
        // realistic prompt would be blocked.
        let out = await makeGate().mask("Frau Anna Schmidt, IBAN DE02120300000000202051")
        let (disposition, risk) = GatewayPolicy.standard.disposition(for: out.scan)
        XCTAssertEqual(disposition, .allowModified)
        XCTAssertEqual(risk, 0, accuracy: 0.0001)
        XCTAssertFalse(out.scan.findings.isEmpty, "findings must stay visible in the audit")
    }

    func testFindingsCarryPIIRuleIDs() async {
        let out = await makeGate().mask("Frau Anna Schmidt, Mail a@b.de")
        let ids = Set(out.scan.findings.map(\.ruleID))
        XCTAssertTrue(ids.contains(PseudonymCategory.person.ruleID))
        XCTAssertTrue(ids.contains(PseudonymCategory.mail.ruleID))
        XCTAssertTrue(out.scan.findings.allSatisfy { $0.category == .pii })
    }

    func testAuditFromPIIDecisionCarriesNoClearData() async throws {
        let out = await makeGate().mask("Frau Anna Schmidt, IBAN DE02120300000000202051")
        let (disposition, risk) = GatewayPolicy.standard.disposition(for: out.scan)
        let decision = GatewayDecision(
            correlationID: "c-1", disposition: disposition, riskScore: risk,
            findings: out.scan.findings, content: out.maskedContent)
        let event = AuditEvent(decision: decision, principal: Principal(subject: "u1"))
        let json = String(data: try JSONEncoder().encode(event), encoding: .utf8) ?? ""

        XCTAssertFalse(json.contains("Anna Schmidt"))
        XCTAssertFalse(json.contains("DE02120300000000202051"))
        XCTAssertTrue(json.contains("PII-001"))
    }

    func testDensityAbstainBlocks() async {
        let policy = PseudonymizationPolicy(
            enabled: true, profile: "streng",
            maxTokenDensity: 0.01, onDensityExceeded: "abstain")
        let out = await makeGate(policy).mask("Frau Anna Schmidt traf Herrn Klaus Mueller.")
        XCTAssertTrue(out.scan.findings.contains { $0.ruleID == PIIGate.ruleDensityExceeded })
        XCTAssertEqual(GatewayPolicy.standard.disposition(for: out.scan).0, .block)
    }

    func testDensityWarnDoesNotBlock() async {
        let policy = PseudonymizationPolicy(
            enabled: true, profile: "streng",
            maxTokenDensity: 0.01, onDensityExceeded: "warn")
        let out = await makeGate(policy).mask("Frau Anna Schmidt traf Herrn Klaus Mueller.")
        XCTAssertTrue(out.scan.findings.contains { $0.ruleID == PIIGate.ruleDensityExceeded })
        XCTAssertNotEqual(GatewayPolicy.standard.disposition(for: out.scan).0, .block)
    }
}

// MARK: - Vault

final class PseudonymVaultTests: XCTestCase {

    func testPartitionPathIsFilesystemSafe() {
        let base = URL(fileURLWithPath: "/tmp/gw")
        let url = PseudonymVault.url(baseDirectory: base, partition: "acme|hr.read,../etc")
        XCTAssertFalse(url.path.contains(".."))
        XCTAssertFalse(url.path.contains("|"))
        XCTAssertTrue(url.lastPathComponent.hasPrefix("pseudonyms-"))
    }

    func testDifferentPartitionsGetDifferentFiles() {
        let base = URL(fileURLWithPath: "/tmp/gw")
        XCTAssertNotEqual(PseudonymVault.url(baseDirectory: base, partition: "acme"),
                          PseudonymVault.url(baseDirectory: base, partition: "globex"))
    }

    func testTokensPersistAcrossVaultInstances() async throws {
        let dir = URL(fileURLWithPath: NSTemporaryDirectory())
            .appendingPathComponent("aigw-test-\(ProcessInfo.processInfo.processIdentifier)")
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = PseudonymVault.url(baseDirectory: dir, partition: "t1")

        let first = Pseudonymizer(vault: PseudonymVault(fileURL: url), policy: .gatewayDefault)
        let a = await first.mask("Frau Anna Schmidt")
        let tokenA = personToken(a.mapping, for: "Anna Schmidt")

        let second = Pseudonymizer(vault: PseudonymVault(fileURL: url), policy: .gatewayDefault)
        let b = await second.mask("Anna Schmidt meldet sich.")
        let tokenB = personToken(b.mapping, for: "Anna Schmidt")

        XCTAssertNotNil(tokenA)
        XCTAssertEqual(tokenA, tokenB)
    }

    func testRestoreReplacesLongestTokenFirst() async {
        // Ten tokens, then `[Person-1]` and `[Person-10]` restored from one text.
        // `restore` replaces the longest form first, so a shorter form cannot split
        // a longer one whatever the dictionary order (the hash seed is per process).
        let vault = PseudonymVault(fileURL: nil)
        for index in 1...10 {
            _ = await vault.token(for: "Wert-\(index)", canonical: "person|name-\(index)", category: .person)
        }
        let restored = await vault.restore("A [Person-1] B [Person-10] C")
        XCTAssertEqual(restored, "A Wert-1 B Wert-10 C")
        XCTAssertFalse(restored.contains("[Person-"), "no token may remain")
    }
}
