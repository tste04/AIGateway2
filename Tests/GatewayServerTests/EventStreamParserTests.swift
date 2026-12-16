// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
@testable import GatewayServer

// MARK: - EventStreamParser: chunk boundaries do not corrupt characters
//
// Line buffering across chunk boundaries is covered by `EventStreamParserTests`
// in GatewayServerTests.swift. This file covers a multibyte UTF-8 sequence cut
// between its bytes, which must not turn into U+FFFD. URLSession delivers
// chunks at arbitrary TCP boundaries, so this happens with non-ASCII content.

final class EventStreamParserUTF8Tests: XCTestCase {

    func testMultibyteCharSplitAcrossChunksIsNotCorrupted() {
        var parser = EventStreamParser(framing: .newlineDelimitedJSON)

        // Line {"m":"grün"} with ü (U+00FC) encoded as 0xC3 0xBC, plus \n.
        var line = Data(#"{"m":"gr"#.utf8)
        line.append(contentsOf: [0xC3, 0xBC] as [UInt8])   // ü
        line.append(Data(#"n"}"#.utf8))
        line.append(0x0A)

        // Cut inside the ü sequence, between 0xC3 and 0xBC.
        let cut = #"{"m":"gr"#.utf8.count + 1
        let first = parser.consume(line.prefix(cut))
        let second = parser.consume(line.suffix(from: line.index(line.startIndex, offsetBy: cut)))

        XCTAssertEqual(first, [], "nothing is delivered before the line boundary")
        XCTAssertEqual(second, [#"{"m":"grün"}"#])
        XCTAssertFalse((second.first ?? "").contains("\u{FFFD}"),
                       "no replacement character: the sequence stays in the byte buffer")
    }
}
