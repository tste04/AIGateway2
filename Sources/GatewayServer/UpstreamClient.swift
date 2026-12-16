// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

// MARK: - Upstream
//
// Outgoing requests use `URLSession`: it ships with the toolchain, so it adds
// no external dependency. Streaming uses the delegate API instead of
// `URLSession.bytes(for:)`, which is unavailable in older Foundation versions
// on Linux.

public struct UpstreamClient: Sendable {

    public let timeout: TimeInterval

    public init(timeout: TimeInterval = 120) {
        self.timeout = timeout
    }

    private func request(url: URL, headers: [String: String], body: Data) -> URLRequest {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = body
        req.timeoutInterval = timeout
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        for (key, value) in headers { req.setValue(value, forHTTPHeaderField: key) }
        return req
    }

    /// Sends the request and returns the response body. Throws `.upstream`
    /// for a non-2xx status.
    public func send(url: URL, headers: [String: String], body: Data) async throws -> Data {
        let (data, response) = try await dataTask(request(url: url, headers: headers, body: body))
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200...299).contains(status) else {
            throw GatewayServerError.upstream(
                status: status, body: String(data: data, encoding: .utf8) ?? "")
        }
        return data
    }

    /// Streams the response. `onChunk` is called on a background thread.
    public func stream(url: URL, headers: [String: String], body: Data,
                       onChunk: @escaping @Sendable (Data) -> Void) async throws {
        let req = request(url: url, headers: headers, body: body)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let delegate = StreamDelegate(onChunk: onChunk) { error in
                if let error { continuation.resume(throwing: error) }
                else { continuation.resume() }
            }
            let session = URLSession(configuration: .default, delegate: delegate, delegateQueue: nil)
            session.dataTask(with: req).resume()
        }
    }

    private func dataTask(_ request: URLRequest) async throws -> (Data, URLResponse) {
        try await withCheckedThrowingContinuation { continuation in
            URLSession.shared.dataTask(with: request) { data, response, error in
                if let error { return continuation.resume(throwing: error) }
                guard let data, let response else {
                    return continuation.resume(
                        throwing: GatewayServerError.upstream(status: 0, body: "empty response"))
                }
                continuation.resume(returning: (data, response))
            }.resume()
        }
    }
}

/// Forwards incoming chunks immediately instead of collecting them.
///
/// On a non-2xx status the body is an error body, not delta events: it is
/// collected and the stream finishes with `.upstream`, as `send` does.
private final class StreamDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let onChunk: @Sendable (Data) -> Void
    private let onFinish: @Sendable (Error?) -> Void
    private var finished = false
    /// 0 means no status yet (network error before the response): chunks are
    /// passed through and completion carries the `error`, if any.
    private var statusCode = 0
    private var errorBody = Data()
    private let lock = NSLock()

    init(onChunk: @escaping @Sendable (Data) -> Void,
         onFinish: @escaping @Sendable (Error?) -> Void) {
        self.onChunk = onChunk
        self.onFinish = onFinish
    }

    private var statusIsError: Bool { statusCode != 0 && !(200...299).contains(statusCode) }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        lock.lock()
        statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
        lock.unlock()
        // Keep receiving on an error status as well, to read the error body.
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        let isError = statusIsError
        if isError { errorBody.append(data) }
        lock.unlock()
        // An error body is not passed on as payload.
        if !isError { onChunk(data) }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        // Finish exactly once: resuming the continuation twice is a fatal error.
        lock.lock(); defer { lock.unlock() }
        guard !finished else { return }
        finished = true
        if statusIsError {
            onFinish(GatewayServerError.upstream(
                status: statusCode, body: String(data: errorBody, encoding: .utf8) ?? ""))
        } else {
            onFinish(error)
        }
        session.finishTasksAndInvalidate()
    }
}

// MARK: - Event parsing

/// Splits a byte stream into event payloads. Handles both framings: SSE
/// (`data: {...}`) and newline-delimited JSON (Ollama).
///
/// The buffer holds bytes, not a string: chunks arrive at arbitrary TCP
/// boundaries, and decoding one that ends inside a multi-byte UTF-8 sequence
/// would produce U+FFFD. Decoding happens only at a line boundary (0x0A never
/// splits a sequence); an incomplete line stays buffered until the rest
/// arrives.
public struct EventStreamParser {

    private let framing: StreamFraming
    private var buffer = Data()

    public init(framing: StreamFraming) {
        self.framing = framing
    }

    public mutating func consume(_ data: Data) -> [String] {
        buffer.append(data)
        var payloads: [String] = []

        while let newline = buffer.firstIndex(of: 0x0A) {
            let lineBytes = buffer[buffer.startIndex..<newline]
            // `Data(...)` rebases the indices of the remainder to 0; a slice
            // would let `startIndex` drift with every line.
            buffer = Data(buffer[buffer.index(after: newline)...])
            let line = String(decoding: lineBytes, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }

            switch framing {
            case .serverSentEvents:
                // Only data lines carry a payload; `event:`, `id:` and comments do not.
                guard line.hasPrefix("data:") else { continue }
                let payload = String(line.dropFirst(5)).trimmingCharacters(in: .whitespaces)
                if !payload.isEmpty { payloads.append(payload) }
            case .newlineDelimitedJSON:
                payloads.append(line)
            }
        }
        return payloads
    }
}
