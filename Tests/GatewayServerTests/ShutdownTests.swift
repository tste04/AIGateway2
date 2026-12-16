// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import XCTest
@testable import GatewayServer
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Graceful shutdown
//
// These tests use real sockets. Without them `stop(drainSeconds:)` would only
// be covered through its configuration field, and the shutdown path would run
// for the first time in production.

final class ShutdownTests: XCTestCase {

    /// Starts the server on a random free port. Fixed ports collide on shared
    /// CI machines, so ports are tried until one binds.
    private func startServer(handler: @escaping HTTPServer.Handler) throws -> (HTTPServer, UInt16) {
        var lastError: Error = GatewayServerError.unsupported("no port tried")
        for _ in 0..<20 {
            let port = UInt16.random(in: 29_000...59_000)
            let server = HTTPServer(port: port, handler: handler)
            do {
                try server.start()
                return (server, port)
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    /// Raw TCP client: URLSession would manage the connection itself, and
    /// these tests need to keep it half open.
    private func connect(_ port: UInt16) -> Int32 {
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
        // Module-qualified call: this helper is itself named `connect`.
        let connected = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa -> Int32 in
                #if canImport(Darwin)
                return Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                #else
                return Glibc.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                #endif
            }
        }
        guard connected == 0 else { close(fd); return -1 }
        return fd
    }

    private func send(_ fd: Int32, _ text: String) {
        _ = text.withCString { cstr in
            write(fd, cstr, strlen(cstr))
        }
    }

    func testStopWaitsForARunningRequestAndReportsClean() throws {
        // A request that takes a while to handle, like an upstream call.
        let (server, port) = try startServer { _, connection in
            try? await Task.sleep(nanoseconds: 300_000_000)
            connection.respond(status: 200, json: ["ok": true])
        }

        let client = connect(port)
        XCTAssertGreaterThanOrEqual(client, 0)
        send(client, "GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
        // Give the request time to reach the handler.
        Thread.sleep(forTimeInterval: 0.1)

        let drained = server.stop(drainSeconds: 5)
        XCTAssertTrue(drained, "the running request must have finished")

        // The response arrives in full despite the stop: draining delivers a
        // call that has already been paid for.
        var buffer = [UInt8](repeating: 0, count: 4096)
        var received = Data()
        while true {
            let n = read(client, &buffer, buffer.count)
            guard n > 0 else { break }
            received.append(contentsOf: buffer[0..<n])
        }
        close(client)
        let text = String(data: received, encoding: .utf8) ?? ""
        XCTAssertTrue(text.contains("200"), "response was: \(text)")
    }

    func testStopReportsFalseWhenTheDeadlinePasses() throws {
        let (server, port) = try startServer { _, connection in
            connection.respond(status: 200, json: ["ok": true])
        }

        // A connection that never completes its request: `serve` blocks in
        // read and the connection counts as active.
        let client = connect(port)
        XCTAssertGreaterThanOrEqual(client, 0)
        send(client, "GET /healthz HTTP/1.1\r\n")
        Thread.sleep(forTimeInterval: 0.15)
        XCTAssertEqual(server.activeConnectionCount(), 1)

        let drained = server.stop(drainSeconds: 0.3)
        XCTAssertFalse(drained, "the drain timeout passed, so the stop must not report clean")
        close(client)
    }

    func testNoNewConnectionsAfterStop() throws {
        let (server, port) = try startServer { _, connection in
            connection.respond(status: 200, json: ["ok": true])
        }
        _ = server.stop(drainSeconds: 0)
        // The listening socket is closed, so a new connection attempt fails.
        Thread.sleep(forTimeInterval: 0.05)
        XCTAssertEqual(connect(port), -1)
    }
}
