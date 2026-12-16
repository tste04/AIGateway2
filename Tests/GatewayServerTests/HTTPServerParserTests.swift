// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
@testable import GatewayServer
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Loopback client for socket tests
//
// The service tests build `HTTPRequest` directly and bypass the parser. These
// tests use real sockets to pin the parser and its hardening paths: 400 on a
// malformed request line, 413, query stripping, rejected Transfer-Encoding.

enum LoopbackClient {

    /// Connects to 127.0.0.1:port. Returns `-1` on failure.
    static func connect(_ port: UInt16) -> Int32 {
        #if canImport(Darwin)
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        #else
        let fd = socket(AF_INET, Int32(SOCK_STREAM.rawValue), 0)
        #endif
        guard fd >= 0 else { return -1 }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
        let ok = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa -> Int32 in
                #if canImport(Darwin)
                return Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                #else
                return Glibc.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                #endif
            }
        }
        guard ok == 0 else { close(fd); return -1 }
        return fd
    }

    static func send(_ fd: Int32, _ text: String) {
        _ = text.withCString { write(fd, $0, strlen($0)) }
    }

    /// Reads until the connection closes (the server sends `Connection: close`).
    static func readAll(_ fd: Int32) -> String {
        var buffer = [UInt8](repeating: 0, count: 4096)
        var received = Data()
        while true {
            let n = read(fd, &buffer, buffer.count)
            guard n > 0 else { break }
            received.append(contentsOf: buffer[0..<n])
        }
        return String(data: received, encoding: .utf8) ?? ""
    }

    /// Starts a server on a free port and returns (server, port).
    static func serve(maxBodyBytes: Int = 1_000_000,
                      handler: @escaping HTTPServer.Handler) throws -> (HTTPServer, UInt16) {
        var lastError: Error = GatewayServerError.unsupported("no port tried")
        for _ in 0..<20 {
            let port = UInt16.random(in: 29_000...59_000)
            let server = HTTPServer(port: port, maxBodyBytes: maxBodyBytes, handler: handler)
            do { try server.start(); return (server, port) } catch { lastError = error }
        }
        throw lastError
    }
}

/// Captures the parsed request so tests can check what the handler received.
private final class ParsedBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: HTTPRequest?
    func set(_ r: HTTPRequest) { lock.lock(); defer { lock.unlock() }; value = r }
    func get() -> HTTPRequest? { lock.lock(); defer { lock.unlock() }; return value }
}

final class HTTPServerParserTests: XCTestCase {

    func testMalformedRequestLineGets400AndDoesNotReachHandler() throws {
        let box = ParsedBox()
        let (server, port) = try LoopbackClient.serve { request, conn in
            box.set(request)
            conn.respond(status: 200, json: ["ok": true])
        }
        defer { server.stop() }

        let fd = LoopbackClient.connect(port)
        XCTAssertGreaterThanOrEqual(fd, 0)
        LoopbackClient.send(fd, "GARBAGE\r\n\r\n")
        let response = LoopbackClient.readAll(fd)
        close(fd)

        XCTAssertTrue(response.contains("400"), "response was: \(response)")
        XCTAssertNil(box.get(), "a malformed request line must not reach the handler")
    }

    func testOversizedBodyGets413BeforeReachingHandler() throws {
        let box = ParsedBox()
        let (server, port) = try LoopbackClient.serve(maxBodyBytes: 64) { request, conn in
            box.set(request)
            conn.respond(status: 200, json: ["ok": true])
        }
        defer { server.stop() }

        let fd = LoopbackClient.connect(port)
        XCTAssertGreaterThanOrEqual(fd, 0)
        // The declared size exceeds the limit: the server must check
        // Content-Length, not only the bytes read so far.
        let body = String(repeating: "x", count: 200)
        LoopbackClient.send(fd, "POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\n"
            + "Content-Length: 200\r\n\r\n\(body)")
        let response = LoopbackClient.readAll(fd)
        close(fd)

        XCTAssertTrue(response.contains("413"), "response was: \(response)")
        XCTAssertNil(box.get(), "an oversized body must not reach the handler")
    }

    func testQueryStringIsStrippedFromPath() throws {
        let box = ParsedBox()
        let (server, port) = try LoopbackClient.serve { request, conn in
            box.set(request)
            conn.respond(status: 200, json: ["ok": true])
        }
        defer { server.stop() }

        let fd = LoopbackClient.connect(port)
        XCTAssertGreaterThanOrEqual(fd, 0)
        LoopbackClient.send(fd, "POST /v1/chat/completions?model=x&debug=1 HTTP/1.1\r\n"
            + "Host: x\r\nContent-Length: 0\r\n\r\n")
        _ = LoopbackClient.readAll(fd)
        close(fd)

        XCTAssertEqual(box.get()?.path, "/v1/chat/completions",
                       "the query string must be stripped before routing")
    }

    func testTransferEncodingIsRejected() throws {
        // Chunked bodies are not supported, and behind a proxy an accepted
        // Transfer-Encoding would be a CL/TE desync vector.
        let box = ParsedBox()
        let (server, port) = try LoopbackClient.serve { request, conn in
            box.set(request); conn.respond(status: 200, json: ["ok": true])
        }
        defer { server.stop() }
        let fd = LoopbackClient.connect(port)
        XCTAssertGreaterThanOrEqual(fd, 0)
        LoopbackClient.send(fd, "POST /x HTTP/1.1\r\nHost: y\r\n"
            + "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        let response = LoopbackClient.readAll(fd)
        close(fd)
        XCTAssertTrue(response.contains("400"), "response was: \(response)")
        XCTAssertNil(box.get())
    }

    func testConflictingContentLengthIsRejected() throws {
        let box = ParsedBox()
        let (server, port) = try LoopbackClient.serve { request, conn in
            box.set(request); conn.respond(status: 200, json: ["ok": true])
        }
        defer { server.stop() }
        let fd = LoopbackClient.connect(port)
        XCTAssertGreaterThanOrEqual(fd, 0)
        LoopbackClient.send(fd, "POST /x HTTP/1.1\r\nHost: y\r\n"
            + "Content-Length: 3\r\nContent-Length: 10\r\n\r\nabc")
        let response = LoopbackClient.readAll(fd)
        close(fd)
        XCTAssertTrue(response.contains("400"), "response was: \(response)")
        XCTAssertNil(box.get())
    }

    func testHeaderNamesAreCaseInsensitive() throws {
        let box = ParsedBox()
        let (server, port) = try LoopbackClient.serve { request, conn in
            box.set(request)
            conn.respond(status: 200, json: ["ok": true])
        }
        defer { server.stop() }

        let fd = LoopbackClient.connect(port)
        XCTAssertGreaterThanOrEqual(fd, 0)
        // Mixed case: the parser folds header names to lowercase.
        LoopbackClient.send(fd, "POST /x HTTP/1.1\r\nHOST: y\r\nContent-LENGTH: 3\r\n\r\nabc")
        _ = LoopbackClient.readAll(fd)
        close(fd)

        XCTAssertEqual(box.get()?.header("content-length"), "3")
        XCTAssertEqual(box.get()?.header("Content-Length"), "3", "header(_:) folds the name itself")
        XCTAssertEqual(box.get()?.body.count, 3)
    }
}
