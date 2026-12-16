// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
@testable import GatewayServer

// MARK: - Configuration sources: file types, environment, documentation

final class ConfigurationSourcesTests: XCTestCase {

    private typealias ConfigurationError = DaemonConfiguration.ConfigurationError

    private func parse(_ json: String,
                       environment: [String: String] = [:]) throws -> DaemonConfiguration {
        try DaemonConfiguration.parse(Data(json.utf8), environment: environment)
    }

    private func assertBadValue(_ json: String,
                                environment: [String: String] = [:],
                                names key: String,
                                file: StaticString = #filePath,
                                line: UInt = #line) {
        XCTAssertThrowsError(try parse(json, environment: environment), file: file, line: line) { error in
            guard case ConfigurationError.badValue(let name, _) = error else {
                return XCTFail("expected badValue, got: \(error)", file: file, line: line)
            }
            XCTAssertEqual(name, key, file: file, line: line)
        }
    }

    private static let repositoryRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    // MARK: Value types in the file

    func testValuesOfTheWrongTypeAreRejected() {
        assertBadValue(#"{"server": {"port": "8080"}}"#, names: "server.port")
        assertBadValue(#"{"server": {"port": true}}"#, names: "server.port")
        assertBadValue(#"{"server": {"port": 8080.5}}"#, names: "server.port")
        assertBadValue(#"{"server": {"loopbackOnly": "false"}}"#, names: "server.loopbackOnly")
        assertBadValue(#"{"server": {"upstream": 3}}"#, names: "server.upstream")
        assertBadValue(#"{"policy": {"blockThreshold": "0.5"}}"#, names: "policy.blockThreshold")
        assertBadValue(#"{"drainSeconds": null}"#, names: "drainSeconds")
    }

    func testANumberIsNotABoolean() {
        // `1` must not switch identity on, and `"true"` must not either.
        assertBadValue(#"{"identity": {"enabled": 1}}"#, names: "identity.enabled")
        assertBadValue(#"{"identity": {"enabled": "true"}}"#, names: "identity.enabled")
    }

    func testAnIntegerIsAcceptedWhereAFractionIsAllowed() throws {
        let config = try parse(#"{"policy": {"blockThreshold": 1}, "drainSeconds": 5}"#)
        XCTAssertEqual(config.policy.blockThreshold, 1.0, accuracy: 0.0001)
        XCTAssertEqual(config.drainSeconds, 5, accuracy: 0.0001)
    }

    func testInvalidJSONIsMalformed() {
        for text in ["{", "not json", "[1,2,3]", "\"text\""] {
            XCTAssertThrowsError(try parse(text), text) { error in
                guard case ConfigurationError.malformed = error else {
                    return XCTFail("expected malformed, got: \(error)")
                }
            }
        }
    }

    // MARK: Environment variables

    func testEnvironmentOverridesFileAndDefaults() throws {
        let config = try parse(#"{"server": {"port": 9000, "upstream": "ollama"}}"#, environment: [
            "AIGATEWAY_SERVER_PORT": "9100",
            "AIGATEWAY_SERVER_UPSTREAM": "openai",
            "AIGATEWAY_SERVER_UPSTREAM_BASE_URL": "https://api.openai.com",
            "AIGATEWAY_SERVER_UPSTREAM_TIMEOUT_SECONDS": "30.5",
            "AIGATEWAY_POLICY_BLOCK_THRESHOLD": "0.5",
            "AIGATEWAY_POLICY_FAIL_CLOSED": "false",
            "AIGATEWAY_STAGES_PII": "false",
            "AIGATEWAY_RATE_LIMIT_ENABLED": "true",
            "AIGATEWAY_RATE_LIMIT_REQUESTS_PER_INTERVAL": "5",
            "AIGATEWAY_QUARANTINE_DETAIL": "masked",
            "AIGATEWAY_MASKING_SESSIONS_ENABLED": "true",
            "AIGATEWAY_MASKING_SESSIONS_EXTENDED_TIME_TO_LIVE": "120",
            "AIGATEWAY_EMBEDDER_BASE_URL": "http://127.0.0.1:11434",
            "AIGATEWAY_NEXT_STAGE": "https://next-stage.example/v1/decide",
            "AIGATEWAY_DRAIN_SECONDS": "3",
        ])

        XCTAssertEqual(config.gateway.port, 9100)
        XCTAssertEqual(config.gateway.upstream, .openai)
        XCTAssertEqual(config.gateway.upstreamBaseURL.absoluteString, "https://api.openai.com")
        XCTAssertEqual(config.gateway.upstreamTimeoutSeconds, 30.5, accuracy: 0.0001)
        XCTAssertEqual(config.policy.blockThreshold, 0.5, accuracy: 0.0001)
        XCTAssertEqual(config.policy.failureMode, .failOpen)
        XCTAssertFalse(config.pii)
        XCTAssertTrue(config.rateLimit.enabled)
        XCTAssertEqual(config.rateLimit.requestsPerInterval, 5)
        XCTAssertEqual(config.quarantine.detail, .masked)
        XCTAssertEqual(config.maskingSessions?.extendedTimeToLive, 120)
        XCTAssertEqual(config.embedderBaseURL?.absoluteString, "http://127.0.0.1:11434")
        XCTAssertEqual(config.nextStageURL?.absoluteString, "https://next-stage.example/v1/decide")
        XCTAssertEqual(config.drainSeconds, 3, accuracy: 0.0001)
    }

    func testAFileValueOfTheWrongTypeIsRejectedEvenWhenOverridden() {
        assertBadValue(#"{"server": {"port": "8080"}}"#,
                       environment: ["AIGATEWAY_SERVER_PORT": "9100"], names: "server.port")
        assertBadValue(#"{"cache": {"enabled": "yes"}}"#,
                       environment: ["AIGATEWAY_CACHE_ENABLED": "false"], names: "cache.enabled")
    }

    func testAnEmptyVariableCountsAsNotSet() throws {
        let config = try parse(#"{"server": {"port": 9000}}"#, environment: [
            "AIGATEWAY_SERVER_PORT": "",
            "AIGATEWAY_UPSTREAM_API_KEY": "",
        ])
        XCTAssertEqual(config.gateway.port, 9000)
        XCTAssertNil(config.gateway.apiKey)
    }

    func testAnUnparsableVariableIsRejectedByName() {
        assertBadValue("{}", environment: ["AIGATEWAY_SERVER_PORT": "eighty"],
                       names: "AIGATEWAY_SERVER_PORT")
        assertBadValue("{}", environment: ["AIGATEWAY_CACHE_ENABLED": "maybe"],
                       names: "AIGATEWAY_CACHE_ENABLED")
        assertBadValue("{}", environment: ["AIGATEWAY_POLICY_BLOCK_THRESHOLD": "high"],
                       names: "AIGATEWAY_POLICY_BLOCK_THRESHOLD")
    }

    func testRangeChecksApplyToVariablesToo() {
        XCTAssertThrowsError(try parse("{}", environment: ["AIGATEWAY_SERVER_PORT": "70000"]))
        XCTAssertThrowsError(try parse("{}", environment: ["AIGATEWAY_SERVER_UPSTREAM": "gemini"]))
    }

    func testBooleanSpellings() throws {
        for (text, expected) in [("true", true), ("TRUE", true), ("1", true), ("yes", true),
                                 ("on", true), ("false", false), ("0", false), ("no", false),
                                 ("Off", false)] {
            let config = try parse("{}", environment: ["AIGATEWAY_STAGES_DLP": text])
            XCTAssertEqual(config.dlp, expected, text)
        }
    }

    func testCrossChecksSeeTheMergedResult() {
        // The cache is enabled in the file, the public bind comes from the
        // environment: together they are rejected without identity.
        XCTAssertThrowsError(try parse(#"{"cache": {"enabled": true}}"#,
                                       environment: ["AIGATEWAY_SERVER_LOOPBACK_ONLY": "false"]))
    }

    // MARK: Starting without a file

    func testWithoutAFileTheEnvironmentIsStillRead() throws {
        let config = try DaemonConfiguration.load(path: nil, environment: [
            "AIGATEWAY_UPSTREAM_API_KEY": "sk-test",
            "AIGATEWAY_SERVER_UPSTREAM": "openai",
        ])
        XCTAssertEqual(config.gateway.apiKey, "sk-test")
        XCTAssertEqual(config.gateway.upstream, .openai)
        XCTAssertEqual(config.gateway.port, 8080)
    }

    func testTheFilePathCanComeFromTheEnvironment() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("aigateway-config-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fromVariable = directory.appendingPathComponent("variable.json")
        let fromArgument = directory.appendingPathComponent("argument.json")
        try Data(#"{"server": {"port": 9001}}"#.utf8).write(to: fromVariable)
        try Data(#"{"server": {"port": 9002}}"#.utf8).write(to: fromArgument)
        let environment = [DaemonConfiguration.configPathVariable: fromVariable.path]

        XCTAssertEqual(try DaemonConfiguration.load(path: nil, environment: environment)
            .gateway.port, 9001)
        XCTAssertEqual(try DaemonConfiguration.load(path: fromArgument.path, environment: environment)
            .gateway.port, 9002, "the argument takes precedence over the variable")
    }

    func testAMissingFileIsAnError() {
        XCTAssertThrowsError(try DaemonConfiguration.load(
            path: "/nonexistent/aigatewayd.json", environment: [:])) { error in
            guard case ConfigurationError.unreadable = error else {
                return XCTFail("expected unreadable, got: \(error)")
            }
        }
    }

    // MARK: Secret redaction stage

    func testSecretRedactionIsOnByDefault() throws {
        XCTAssertTrue(DaemonConfiguration().secrets)
        XCTAssertTrue(try parse("{}").secrets)
        XCTAssertFalse(try parse(#"{"stages": {"secrets": false}}"#).secrets)
        XCTAssertFalse(try parse("{}", environment: ["AIGATEWAY_STAGES_SECRETS": "false"]).secrets)
    }

    func testTheDefaultPipelineRedactsCredentialsButNotInternalURLs() async {
        var config = DaemonConfiguration()
        config.policy.stageBudgetMilliseconds = 10_000
        let outcome = await config.makePipeline().process(
            ChatRequest(model: "m", messages: [ChatMessage(
                role: .user,
                content: "Use AKIAIOSFODNN7EXAMPLE against https://wiki.internal/page")]),
            principal: .anonymous)
        let forwarded = outcome.forward?.scannableText ?? ""
        XCTAssertFalse(forwarded.contains("AKIAIOSFODNN7EXAMPLE"))
        XCTAssertTrue(forwarded.contains("[SECRET]"))
        XCTAssertTrue(forwarded.contains("wiki.internal"), "the DLP stage is off by default")
    }

    func testDisablingSecretRedactionLeavesCredentialsToTheOperator() async {
        var config = DaemonConfiguration()
        config.secrets = false
        config.dlp = true
        config.policy.stageBudgetMilliseconds = 10_000
        let outcome = await config.makePipeline().process(
            ChatRequest(model: "m", messages: [ChatMessage(
                role: .user,
                content: "Use AKIAIOSFODNN7EXAMPLE against https://wiki.internal/page")]),
            principal: .anonymous)
        let forwarded = outcome.forward?.scannableText ?? ""
        XCTAssertTrue(forwarded.contains("AKIAIOSFODNN7EXAMPLE"))
        XCTAssertFalse(forwarded.contains("wiki.internal"))
    }

    // MARK: Documentation stays in step with the parser

    func testEveryVariableIsDocumentedInTheEnvExample() throws {
        let text = try String(contentsOf: Self.repositoryRoot.appendingPathComponent(".env.example"),
                              encoding: .utf8)
        var documented: Set<String> = []
        for line in text.split(separator: "\n") {
            var entry = line.trimmingCharacters(in: .whitespaces)
            if entry.hasPrefix("#") { entry.removeFirst() }
            entry = entry.trimmingCharacters(in: .whitespaces)
            guard entry.hasPrefix("AIGATEWAY_"), let equals = entry.firstIndex(of: "=") else { continue }
            documented.insert(String(entry[..<equals]))
        }
        XCTAssertEqual(documented.sorted(), DaemonConfiguration.environmentVariableNames)
    }

    func testVariableNamesFollowTheSectionAndKey() {
        let names = DaemonConfiguration.environmentVariableNames
        for expected in ["AIGATEWAY_CONFIG", "AIGATEWAY_UPSTREAM_API_KEY",
                         "AIGATEWAY_SERVER_UPSTREAM_BASE_URL",
                         "AIGATEWAY_CACHE_MAX_ENTRIES_PER_PARTITION",
                         "AIGATEWAY_RATE_LIMIT_REQUESTS_PER_INTERVAL",
                         "AIGATEWAY_MASKING_SESSIONS_EXTENDED_TIME_TO_LIVE",
                         "AIGATEWAY_NEXT_STAGE"] {
            XCTAssertTrue(names.contains(expected), expected)
        }
        XCTAssertEqual(names, names.sorted())
        XCTAssertEqual(Set(names).count, names.count)
    }

    func testTheExampleFilesParse() throws {
        let docs = Self.repositoryRoot.appendingPathComponent("docs")
        let full = try DaemonConfiguration.load(
            contentsOf: docs.appendingPathComponent("aigatewayd.example.json"), environment: [:])
        XCTAssertEqual(full.gateway.port, 8080)
        let stage = try DaemonConfiguration.load(
            contentsOf: docs.appendingPathComponent("aigatewayd.stage.example.json"), environment: [:])
        XCTAssertNotNil(stage.nextStageURL)
        XCTAssertNotNil(stage.maskingSessions)
    }
}
