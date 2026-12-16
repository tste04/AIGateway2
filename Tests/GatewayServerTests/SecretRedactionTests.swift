// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
import InputFirewall
@testable import GatewayServer

// MARK: - Secrets do not leave the gateway
//
// The injection stage detects secrets (SEC rules, weighted), but a single
// secret in a user message scores below the block threshold. The DLP stage
// redacts them after masking and before the cache key is built, so a secret
// reaches neither the provider nor the cache index.

final class SecretRedactionTests: XCTestCase {

    private func pipeline() -> GatewayPipeline {
        var policy = GatewayPolicy.standard
        policy.stageBudgetMilliseconds = 10_000
        return GatewayPipeline(
            pii: PIIGate(policy: .gatewayDefault, baseDirectory: nil),
            dlp: DLPScanner(),
            policy: policy,
            cache: SemanticCache(policy: .on))
    }

    func testSecretIsRedactedBeforeUpstream() async {
        let secret = "AKIAIOSFODNN7EXAMPLE"
        let outcome = await pipeline().process(
            ChatRequest(model: "m", messages: [ChatMessage(role: .user, content: "Token \(secret) nutzen")]),
            principal: .anonymous)

        let forwarded = outcome.forward?.scannableText ?? ""
        XCTAssertFalse(forwarded.contains(secret), "the secret must not reach the provider")
        XCTAssertTrue(forwarded.contains("[SECRET]"))
        XCTAssertTrue(outcome.decision.findings.contains { $0.ruleID == "SEC-002" },
                      "the injection stage detects the secret")
        XCTAssertTrue(outcome.decision.findings.contains { $0.ruleID == "DLP-011" },
                      "DLP redacts it")
    }

    /// One format, both stages: the secret is not forwarded, and detection
    /// (SEC) and redaction (DLP) both appear in the audit.
    private func assertRedacted(_ secret: String, sec: RuleID, dlp: RuleID,
                                file: StaticString = #filePath,
                                line: UInt = #line) async {
        let outcome = await pipeline().process(
            ChatRequest(model: "m", messages: [ChatMessage(
                role: .user, content: "Nimm bitte \(secret) dafuer.")]),
            principal: .anonymous)
        let forwarded = outcome.forward?.scannableText ?? ""
        XCTAssertFalse(forwarded.contains(secret),
                       "\(sec): the secret must not reach the provider",
                       file: file, line: line)
        XCTAssertTrue(forwarded.contains("[SECRET]"), file: file, line: line)
        XCTAssertTrue(outcome.decision.findings.contains { $0.ruleID == sec },
                      "\(sec) detects", file: file, line: line)
        XCTAssertTrue(outcome.decision.findings.contains { $0.ruleID == dlp },
                      "\(dlp) redacts", file: file, line: line)
    }

    func testGoogleAPIKeyIsRedacted() async {
        await assertRedacted("AIzaFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK",
                             sec: "SEC-008", dlp: "DLP-017")
    }

    func testStripeLiveKeyIsRedacted() async {
        await assertRedacted("sk_live_FAKEFAKEFAKEFAKEFAKE",
                             sec: "SEC-009", dlp: "DLP-018")
    }

    func testStripeTestKeyPassesUntouched() async {
        // Counterpart to the live key: test keys are worthless and appear
        // legitimately in documentation, so no finding and no redaction.
        let outcome = await pipeline().process(
            ChatRequest(model: "m", messages: [ChatMessage(
                role: .user, content: "Beispiel: sk_test_FAKEFAKEFAKEFAKEFAKE")]),
            principal: .anonymous)
        let forwarded = outcome.forward?.scannableText ?? ""
        XCTAssertTrue(forwarded.contains("sk_test_FAKEFAKEFAKEFAKEFAKE"))
        XCTAssertFalse(outcome.decision.findings.contains { $0.ruleID == "SEC-009" })
    }

    func testGitLabTokenIsRedacted() async {
        await assertRedacted("glpat-FAKEFAKEFAKEFAKEFAKE",
                             sec: "SEC-010", dlp: "DLP-019")
    }

    func testNpmTokenIsRedacted() async {
        await assertRedacted("npm_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE",
                             sec: "SEC-011", dlp: "DLP-020")
    }

    func testHuggingFaceTokenIsRedacted() async {
        await assertRedacted("hf_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAK",
                             sec: "SEC-012", dlp: "DLP-021")
    }

    func testGermanPasswordAssignmentIsRedacted() async {
        await assertRedacted(#"passwort = "S3hrGeheim99""#,
                             sec: "SEC-013", dlp: "DLP-022")
    }

    func testPasswordTalkWithoutValueIsNoFinding() async {
        // The rule is narrow: no finding without a quoted value. Plain talk
        // about passwords is not a secret.
        let outcome = await pipeline().process(
            ChatRequest(model: "m", messages: [ChatMessage(
                role: .user, content: "Mein Passwort ist sicher und bleibt geheim.")]),
            principal: .anonymous)
        XCTAssertFalse(outcome.decision.findings.contains { $0.ruleID == "SEC-013" })
        XCTAssertTrue(outcome.forward?.scannableText.contains("Passwort ist sicher") ?? false)
    }

    func testGenericSkPatternCoversOpenAIAndAnthropicKeys() async {
        // SEC-006 (sk-...) covers the keys of the large model providers
        // generically, which is why OpenAI and Anthropic have no rules of
        // their own. This test pins that coverage, so narrowing the sk-
        // pattern cannot lose it silently.
        await assertRedacted("sk-FAKEFAKEFAKEFAKEFAKEFAKE",
                             sec: "SEC-006", dlp: "DLP-015")
        await assertRedacted("sk-ant-FAKEFAKEFAKEFAKEFAKEFAKE",
                             sec: "SEC-006", dlp: "DLP-015")
    }

    func testRedactedSecretDoesNotEnterTheCacheKey() async {
        // The cache key is built from the forwarded text after the DLP stage,
        // so a redacted secret cannot end up in the cache index.
        let secret = "AKIAIOSFODNN7EXAMPLE"
        let pipe = pipeline()
        let outcome = await pipe.process(
            ChatRequest(model: "m", messages: [ChatMessage(role: .user, content: "Key \(secret)")]),
            principal: .anonymous)
        let key = CacheKey(partition: Principal.anonymous.cachePartition, request: outcome.forward!)
        XCTAssertFalse(key.prompt.contains(secret), "no secret in the cache key")
    }
}
