// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Embeddings for the semantic cache stage
//
// One HTTP implementation with a configurable base URL (a local Ollama or a
// cloud API); no model runs in-process. The embedder is optional: without it
// the cache serves exact hits only.

public protocol Embedder: Sendable {
    /// Returns the embedding vector for `text`. Throws if the service is
    /// unreachable; the caller then falls back to exact hits.
    func embed(_ text: String) async throws -> [Double]
}

/// Fetches vectors over HTTP. Accepts the three common response shapes:
///
///   Ollama (older):  `{"embedding": [...]}`
///   Ollama (newer):  `{"embeddings": [[...]]}`
///   OpenAI-style:    `{"data": [{"embedding": [...]}]}`
public struct HTTPEmbedder: Embedder {

    private let url: URL
    private let model: String
    private let apiKey: String?
    private let client: UpstreamClient

    /// - Parameters:
    ///   - baseURL: Base URL of the service, e.g. `http://127.0.0.1:11434`.
    ///   - path: Endpoint below the base URL. Defaults to Ollama's path.
    ///   - timeout: Kept short: the cache sits in the request path, and a
    ///     slow embedder must not cost more than the model call it saves.
    public init(baseURL: URL,
                path: String = "api/embeddings",
                model: String = "nomic-embed-text",
                apiKey: String? = nil,
                timeout: TimeInterval = 2) {
        self.url = baseURL.appendingPathComponent(path)
        self.model = model
        self.apiKey = apiKey
        self.client = UpstreamClient(timeout: timeout)
    }

    public func embed(_ text: String) async throws -> [Double] {
        // Ollama reads `prompt`, OpenAI-style services read `input`.
        let body = try JSONHelper.data(["model": model, "prompt": text, "input": text])
        var headers: [String: String] = [:]
        if let apiKey { headers["Authorization"] = "Bearer \(apiKey)" }

        let data = try await client.send(url: url, headers: headers, body: body)
        guard let vector = Self.vector(from: try JSONHelper.object(data)) else {
            throw GatewayServerError.upstream(status: 0, body: "embedding response has no vector")
        }
        return vector
    }

    static func vector(from dict: [String: Any]) -> [Double]? {
        if let flat = doubles(from: dict["embedding"]) { return flat }
        if let nested = (dict["embeddings"] as? [Any])?.first, let v = doubles(from: nested) { return v }
        if let entry = (dict["data"] as? [[String: Any]])?.first,
           let v = doubles(from: entry["embedding"]) {
            return v
        }
        return nil
    }

    /// Reads a number array that JSONSerialization delivers as `[Double]` or,
    /// commonly on Linux, as `[NSNumber]`. Returns `nil` for an empty array or
    /// a non-array.
    static func doubles(from value: Any?) -> [Double]? {
        if let d = value as? [Double], !d.isEmpty { return d }
        if let n = value as? [NSNumber], !n.isEmpty { return n.map(\.doubleValue) }
        return nil
    }
}

// MARK: - Similarity

enum VectorMath {

    /// Returns `nil` if the vectors are not comparable (different lengths,
    /// zero vector), so the caller sees no hit rather than a made-up score.
    static func cosineSimilarity(_ a: [Double], _ b: [Double]) -> Double? {
        guard a.count == b.count, !a.isEmpty else { return nil }
        var dot = 0.0, normA = 0.0, normB = 0.0
        for index in 0..<a.count {
            dot += a[index] * b[index]
            normA += a[index] * a[index]
            normB += b[index] * b[index]
        }
        guard normA > 0, normB > 0 else { return nil }
        return dot / (normA.squareRoot() * normB.squareRoot())
    }
}
