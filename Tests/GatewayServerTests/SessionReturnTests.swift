// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
import InputFirewall
@testable import GatewayServer

// MARK: - Return endpoints (`/v1/session/*`)
//
// In stage mode the next stage sends the finished text back and gets the
// original values through /v1/session/unmask. extend and close control the
// session TTL. Tested through `GatewayService.handle` with a recording
// responder, as in GatewayServiceTests.

private final class RecordingResponder: HTTPResponder, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var status: Int?
    private(set) var body: Data?

    func respond(status: Int, contentType: String, body: Data, extraHeaders: [String: String]) {
        lock.lock(); defer { lock.unlock() }
        self.status = status
        self.body = body
    }
    func beginStream(contentType: String, extraHeaders: [String: String]) {}
    @discardableResult func writeChunk(_ text: String) -> Bool { true }
    func endStream() {}

    var bodyJSON: [String: Any] {
        body.flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
    }
}

private struct StubDownstream: Downstream {
    func send(_ handoff: GatewayHandoff) async throws -> ChatResponse {
        ChatResponse(model: "fake", content: "ok")
    }
    @discardableResult
    func stream(_ handoff: GatewayHandoff,
                onDelta: @escaping @Sendable (String) -> Void) async throws -> TokenUsage? { nil }
}

final class SessionReturnTests: XCTestCase {

    private var store: MaskingSessionStore!
    private var service: GatewayService!

    override func setUp() {
        store = MaskingSessionStore()
        var policy = GatewayPolicy.standard
        policy.stageBudgetMilliseconds = 10_000
        // With the PII stage: only a non-empty mapping is parked, so the
        // mode tests need real PII content.
        let pipeline = GatewayPipeline(
            pii: PIIGate(policy: .gatewayDefault, baseDirectory: nil),
            policy: policy, sessions: store)
        service = GatewayService(configuration: GatewayConfiguration(),
                                 pipeline: pipeline,
                                 downstream: StubDownstream())
    }

    private var partition: String { Principal.anonymous.cachePartition }

    private func park(_ mapping: [String: String], correlationID: String = "corr-1",
                      partition: String? = nil) async {
        await store.park(MaskingSession(mapping: mapping),
                         correlationID: correlationID,
                         partition: partition ?? self.partition)
    }

    private func post(_ path: String, _ json: [String: Any]) async -> RecordingResponder {
        let responder = RecordingResponder()
        await service.handle(
            HTTPRequest(method: "POST", path: path, headers: [:],
                        body: try! JSONSerialization.data(withJSONObject: json)),
            responder)
        return responder
    }

    func testUnmaskReturnsCleartextAndClosesByDefault() async {
        await park(["[Person-1]": "Alice Meier"])
        let first = await post("/v1/session/unmask",
                               ["correlation_id": "corr-1",
                                "content": "Antwort fuer [Person-1]."])
        XCTAssertEqual(first.status, 200)
        XCTAssertEqual(first.bodyJSON["content"] as? String, "Antwort fuer Alice Meier.")
        XCTAssertEqual(first.bodyJSON["restored"] as? Bool, true)

        // Unmasking is the last step: the mapping is gone afterwards.
        let second = await post("/v1/session/unmask",
                                ["correlation_id": "corr-1",
                                 "content": "[Person-1]"])
        XCTAssertEqual(second.bodyJSON["restored"] as? Bool, false)
        XCTAssertEqual(second.bodyJSON["content"] as? String, "[Person-1]",
                       "without a mapping the placeholders stay visible")
    }

    func testKeepLeavesTheSessionForAPreview() async {
        await park(["[Person-1]": "Alice"])
        _ = await post("/v1/session/unmask",
                       ["correlation_id": "corr-1", "content": "[Person-1]",
                        "keep": true])
        let again = await post("/v1/session/unmask",
                               ["correlation_id": "corr-1", "content": "[Person-1]"])
        XCTAssertEqual(again.bodyJSON["restored"] as? Bool, true,
                       "keep leaves the mapping in place for the approval preview")
    }

    func testForeignPartitionGetsPlaceholdersNotData() async {
        // Knowing the correlation ID is not enough: the mapping belongs to
        // another partition, so the text comes back unresolved.
        await park(["[Person-1]": "Geheim"], partition: "tenant-b|scope")
        let response = await post("/v1/session/unmask",
                                  ["correlation_id": "corr-1", "content": "[Person-1]"])
        XCTAssertEqual(response.bodyJSON["restored"] as? Bool, false)
        XCTAssertEqual(response.bodyJSON["content"] as? String, "[Person-1]")
    }

    func testExtendThenCloseLifecycle() async {
        await park(["[Person-1]": "Alice"])
        let extended = await post("/v1/session/extend", ["correlation_id": "corr-1"])
        XCTAssertEqual(extended.status, 200)
        XCTAssertEqual(extended.bodyJSON["extended"] as? Bool, true)

        let closed = await post("/v1/session/close", ["correlation_id": "corr-1"])
        XCTAssertEqual(closed.status, 200)

        let afterwards = await post("/v1/session/unmask",
                                    ["correlation_id": "corr-1", "content": "[Person-1]"])
        XCTAssertEqual(afterwards.bodyJSON["restored"] as? Bool, false)
    }

    func testExtendingAnUnknownSessionSaysSo() async {
        let response = await post("/v1/session/extend", ["correlation_id": "niemand"])
        XCTAssertEqual(response.status, 404)
        XCTAssertEqual(response.bodyJSON["extended"] as? Bool, false)
    }

    func testMissingFieldsAreRejected() async {
        let noID = await post("/v1/session/unmask", ["content": "x"])
        XCTAssertEqual(noID.status, 400)
        let noContent = await post("/v1/session/unmask", ["correlation_id": "c"])
        XCTAssertEqual(noContent.status, 400)
    }

    func testUnknownSessionRouteIs404() async {
        let response = await post("/v1/session/steal", ["correlation_id": "c"])
        XCTAssertEqual(response.status, 404)
    }

    // MARK: Masking round trip per mode

    private func chat() -> [String: Any] {
        // Contains PII, because empty mappings are not parked.
        ["model": "m", "stream": false,
         "messages": [["role": "user",
                       "content": "Bitte an Frau Anna Schmidt senden."]]]
    }

    func testProxyModeClosesTheParkedSessionAfterTheAnswer() async {
        // Proxy mode: the masking round trip ends with the answer, and
        // nothing comes back for the session later.
        let responder = await post("/v1/chat/completions", chat())
        XCTAssertEqual(responder.status, 200)
        let remaining = await store.count()
        XCTAssertEqual(remaining, 0)
    }

    func testStageModeKeepsTheParkedSessionForTheReturnPath() async {
        // Stage mode: the next stage (a dead port here, the failure does not
        // matter) keeps working, so the mapping must survive for the return
        // endpoints.
        var policy = GatewayPolicy.standard
        policy.stageBudgetMilliseconds = 10_000
        let staged = GatewayService(
            configuration: GatewayConfiguration(),
            pipeline: GatewayPipeline(
                pii: PIIGate(policy: .gatewayDefault, baseDirectory: nil),
                policy: policy, sessions: store),
            downstream: StageDownstream(url: URL(string: "http://127.0.0.1:9/v1/decide")!))

        let responder = RecordingResponder()
        await staged.handle(
            HTTPRequest(method: "POST", path: "/v1/chat/completions", headers: [:],
                        body: try! JSONSerialization.data(withJSONObject: chat())),
            responder)

        let remaining = await store.count()
        XCTAssertEqual(remaining, 1, "the masking round trip stays open for the return endpoints")
    }
}
