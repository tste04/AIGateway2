// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
import GatewayCore
@testable import GatewayServer

// MARK: - In-band stream errors are surfaced
//
// A provider can answer a stream request with HTTP 200 and then send the
// error as an event ({"error": …}). Regression: the collector must record it
// as a pending failure. Otherwise the client gets an empty, seemingly
// complete 200 response and the audit records a success.

final class ProviderStreamFailureTests: XCTestCase {

    private func surfacesError(_ dialect: ProviderAdapter, _ raw: String) -> Bool {
        let collector = ProviderDownstream.collector(for: dialect)
        _ = collector.consume(Data(raw.utf8))
        return collector.pendingFailure() != nil
    }

    func testOpenAIInStreamErrorIsSurfaced() {
        XCTAssertTrue(surfacesError(OpenAIAdapter(),
                                    "data: {\"error\":{\"message\":\"rate limit\"}}\n\n"))
    }

    func testAnthropicInStreamErrorIsSurfaced() {
        XCTAssertTrue(surfacesError(AnthropicAdapter(),
                                    "data: {\"type\":\"error\",\"error\":{\"message\":\"overloaded\"}}\n\n"))
    }

    func testOllamaInStreamErrorIsSurfaced() {
        XCTAssertTrue(surfacesError(OllamaAdapter(), "{\"error\":\"model not found\"}\n"))
    }

    func testNormalDeltaIsNotMistakenForError() {
        // No false alarm: an ordinary text delta has no error key.
        let collector = ProviderDownstream.collector(for: OpenAIAdapter())
        let deltas = collector.consume(Data("data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n".utf8))
        XCTAssertEqual(deltas, ["hi"])
        XCTAssertNil(collector.pendingFailure())
    }

    func testFailureCarriesTheProviderMessage() {
        let collector = ProviderDownstream.collector(for: OllamaAdapter())
        _ = collector.consume(Data("{\"error\":\"boom\"}\n".utf8))
        guard case .upstream(let status, let body)? = collector.pendingFailure() else {
            return XCTFail("expected .upstream")
        }
        XCTAssertEqual(status, 0, "in-band error: the HTTP status was 200, unknown here")
        XCTAssertEqual(body, "boom")
    }
}
