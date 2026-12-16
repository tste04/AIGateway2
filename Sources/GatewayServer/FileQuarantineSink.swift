// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore

// MARK: - Persistent quarantine sink
//
// Keeps samples across restarts. Configuring a storage directory is the
// operator's explicit decision to write quarantined content to disk.
//
// One file per sample with the expiry in the file name
// (`q-<expiry-ms>-<id>.json`), so expiring needs a directory listing and a
// delete. A daily journal file would keep entries past their retention, which
// the `QuarantineSink` contract does not allow.

public actor FileQuarantineSink: QuarantineSink {

    public struct SetupError: Error, CustomStringConvertible, Sendable {
        public let description: String
    }

    private let directory: URL
    private let maxSamples: Int
    private let encoder: JSONEncoder
    private var failedWrites = 0

    /// Creates the directory and probes it with a test write, so a
    /// misconfiguration fails at startup and not as a silent loss on the
    /// first sample.
    public init(directory: URL, maxSamples: Int = 10_000) throws {
        self.directory = directory
        self.maxSamples = maxSamples
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        self.encoder = encoder

        do {
            try FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: true)
        } catch {
            throw SetupError(description:
                "quarantine directory '\(directory.path)' cannot be created: \(error)")
        }
        let probe = directory.appendingPathComponent(".write-probe")
        do {
            try Data("probe".utf8).write(to: probe)
            try FileManager.default.removeItem(at: probe)
        } catch {
            throw SetupError(description:
                "quarantine directory '\(directory.path)' is not writable: \(error)")
        }
    }

    public func store(_ sample: QuarantineSample) async {
        sweep(now: sample.timestamp)
        let expiryMilliseconds = Int(sample.expiresAt.timeIntervalSince1970 * 1000)
        let name = "q-\(expiryMilliseconds)-\(UUID().uuidString).json"
        do {
            let data = try encoder.encode(sample)
            try data.write(to: directory.appendingPathComponent(name), options: .atomic)
        } catch {
            // `store` cannot throw; the counter makes the loss visible.
            failedWrites += 1
        }
        enforceCap()
    }

    /// Bounds disk usage: above `maxSamples`, the samples with the earliest
    /// expiry are removed first.
    private func enforceCap() {
        let files = storedFileURLs()
        guard files.count > maxSamples else { return }
        let byExpiry = files.sorted {
            (Self.expiry(of: $0) ?? .distantPast) < (Self.expiry(of: $1) ?? .distantPast)
        }
        for url in byExpiry.prefix(files.count - maxSamples) {
            try? FileManager.default.removeItem(at: url)
        }
    }

    /// Number of samples that could not be written.
    public func failedWriteCount() -> Int { failedWrites }

    /// Removes expired samples. Runs before every `store`; call it
    /// periodically as well so that an idle instance honors the retention.
    /// Files without a parsable expiry in their name are left alone.
    public func sweep(now: Date = Date()) {
        for url in storedFileURLs() {
            guard let expiry = Self.expiry(of: url) else { continue }
            if expiry <= now {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }

    private func storedFileURLs() -> [URL] {
        let contents = (try? FileManager.default.contentsOfDirectory(
            at: directory, includingPropertiesForKeys: nil)) ?? []
        return contents.filter {
            $0.lastPathComponent.hasPrefix("q-") && $0.pathExtension == "json"
        }
    }

    /// Reads the expiry from the file name `q-<expiry-ms>-<id>.json`.
    private static func expiry(of url: URL) -> Date? {
        let parts = url.lastPathComponent.split(separator: "-", maxSplits: 2)
        guard parts.count == 3, let milliseconds = Double(parts[1]) else { return nil }
        return Date(timeIntervalSince1970: milliseconds / 1000)
    }
}
