// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore
import InputFirewall

// MARK: - File-based configuration
//
// Translates a JSON file into ready-made components. It lives in
// `GatewayServer` so that host programs can use it and tests need no process.
//
// Secrets come from the environment only, never from the file: configuration
// files end up in version control, backups and bug reports. Unknown keys are
// an error, so a misspelled setting cannot be silently ignored.

public struct DaemonConfiguration: Sendable {

    public var gateway: GatewayConfiguration
    public var policy: GatewayPolicy
    public var pii: Bool
    public var dlp: Bool
    public var malware: Bool
    public var cache: SemanticCachePolicy
    public var rateLimit: RateLimitPolicy
    public var quarantine: QuarantinePolicy
    /// Quarantine directory. `nil` selects the in-memory sink, a value the
    /// file sink (see `makeQuarantineSink()`).
    public var quarantineDirectory: URL?
    public var maskingSessions: MaskingSessionPolicy?
    /// Endpoint of the next stage. Set selects stage mode, `nil` proxy mode.
    public var nextStageURL: URL?
    /// Drain timeout in seconds for in-flight requests at shutdown.
    public var drainSeconds: TimeInterval
    /// HTTP embedder for the semantic cache. `nil` leaves the cache exact-only.
    /// Its API key comes from `AIGATEWAY_EMBEDDER_API_KEY`.
    public var embedderBaseURL: URL?
    public var embedderPath: String
    public var embedderModel: String
    public var embedderTimeout: TimeInterval
    public var embedderAPIKey: String?
    /// Tenant identity via the shared secret in `AIGATEWAY_IDENTITY_SECRET`.
    /// Off means every caller is anonymous and shares one partition.
    public var identityEnabled: Bool
    /// Whether requests without identity headers pass as anonymous.
    public var identityAllowAnonymous: Bool
    public var identitySecret: String?

    public init(gateway: GatewayConfiguration = GatewayConfiguration(),
                policy: GatewayPolicy = .standard,
                pii: Bool = true,
                dlp: Bool = false,
                malware: Bool = true,
                cache: SemanticCachePolicy = .standard,
                rateLimit: RateLimitPolicy = .standard,
                quarantine: QuarantinePolicy = QuarantinePolicy(),
                quarantineDirectory: URL? = nil,
                maskingSessions: MaskingSessionPolicy? = nil,
                nextStageURL: URL? = nil,
                drainSeconds: TimeInterval = 15,
                embedderBaseURL: URL? = nil,
                embedderPath: String = "api/embeddings",
                embedderModel: String = "nomic-embed-text",
                embedderTimeout: TimeInterval = 2,
                embedderAPIKey: String? = nil,
                identityEnabled: Bool = false,
                identityAllowAnonymous: Bool = true,
                identitySecret: String? = nil) {
        self.gateway = gateway
        self.policy = policy
        self.pii = pii
        self.dlp = dlp
        self.malware = malware
        self.cache = cache
        self.rateLimit = rateLimit
        self.quarantine = quarantine
        self.quarantineDirectory = quarantineDirectory
        self.maskingSessions = maskingSessions
        self.nextStageURL = nextStageURL
        self.drainSeconds = drainSeconds
        self.embedderBaseURL = embedderBaseURL
        self.embedderPath = embedderPath
        self.embedderModel = embedderModel
        self.embedderTimeout = embedderTimeout
        self.embedderAPIKey = embedderAPIKey
        self.identityEnabled = identityEnabled
        self.identityAllowAnonymous = identityAllowAnonymous
        self.identitySecret = identitySecret
    }

    // MARK: - Loading

    public enum ConfigurationError: Error, Equatable, CustomStringConvertible {
        case unreadable(String)
        case malformed(String)
        case unknownKeys([String], section: String)
        case badValue(String, String)

        public var description: String {
            switch self {
            case .unreadable(let path): return "cannot read configuration at \(path)"
            case .malformed(let detail): return "malformed configuration: \(detail)"
            case .unknownKeys(let keys, let section):
                return "unknown keys in '\(section)': \(keys.sorted().joined(separator: ", "))"
            case .badValue(let key, let detail): return "bad value for '\(key)': \(detail)"
            }
        }
    }

    public static func load(contentsOf url: URL,
                            environment: [String: String] = ProcessInfo.processInfo.environment)
    throws -> DaemonConfiguration {
        guard let data = try? Data(contentsOf: url) else {
            throw ConfigurationError.unreadable(url.path)
        }
        return try parse(data, environment: environment)
    }

    public static func parse(_ data: Data,
                             environment: [String: String] = [:]) throws -> DaemonConfiguration {
        guard let rootObject = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw ConfigurationError.malformed("top level is not a JSON object")
        }
        var config = DaemonConfiguration()
        var root = Section(name: "root", values: rootObject)

        if var server = try root.subsection("server") {
            if let port = server.int("port") {
                guard (1...65_535).contains(port) else {
                    throw ConfigurationError.badValue("server.port", "outside 1...65535")
                }
                config.gateway.port = UInt16(port)
            }
            if let loopback = server.bool("loopbackOnly") { config.gateway.loopbackOnly = loopback }
            if let name = server.string("upstream") {
                guard let kind = ProviderKind(rawValue: name) else {
                    throw ConfigurationError.badValue("server.upstream", "unknown provider '\(name)'")
                }
                config.gateway.upstream = kind
            }
            if let raw = server.string("upstreamBaseURL") {
                guard let url = URL(string: raw) else {
                    throw ConfigurationError.badValue("server.upstreamBaseURL", "not a URL")
                }
                config.gateway.upstreamBaseURL = url
            }
            if let bytes = server.int("maxBodyBytes") { config.gateway.maxBodyBytes = bytes }
            if let debug = server.bool("debugErrorDetails") { config.gateway.debugErrorDetails = debug }
            if let value = server.int("readTimeoutSeconds") {
                config.gateway.readTimeoutSeconds = value
            }
            if let value = server.int("maxConcurrentConnections") {
                config.gateway.maxConcurrentConnections = value
            }
            if let value = server.double("upstreamTimeoutSeconds") {
                config.gateway.upstreamTimeoutSeconds = value
            }
            try server.finish()
        }

        // Environment only. An `apiKey` in the file fails as an unknown key.
        config.gateway.apiKey = environment["AIGATEWAY_UPSTREAM_API_KEY"]

        if var policy = try root.subsection("policy") {
            if let value = policy.double("blockThreshold") { config.policy.blockThreshold = value }
            if let value = policy.int("maxInputBytes") { config.policy.maxInputBytes = value }
            if let value = policy.int("maxMessages") { config.policy.maxMessages = value }
            if let value = policy.double("stageBudgetMilliseconds") {
                config.policy.stageBudgetMilliseconds = value
            }
            if let value = policy.bool("failClosed") {
                config.policy.failureMode = value ? .failClosed : .failOpen
            }
            if let value = policy.bool("capClientSystemTrust") {
                config.policy.capClientSystemTrust = value
            }
            try policy.finish()
        }

        if var stages = try root.subsection("stages") {
            if let value = stages.bool("pii") { config.pii = value }
            if let value = stages.bool("dlp") { config.dlp = value }
            if let value = stages.bool("malware") { config.malware = value }
            try stages.finish()
        }

        if var cache = try root.subsection("cache") {
            if let value = cache.bool("enabled") { config.cache.enabled = value }
            if let value = cache.double("timeToLive") { config.cache.timeToLive = value }
            if let value = cache.int("maxEntries") { config.cache.maxEntries = value }
            if let value = cache.int("maxEntriesPerPartition") {
                config.cache.maxEntriesPerPartition = value
            }
            if let value = cache.double("similarityThreshold") {
                config.cache.similarityThreshold = value
            }
            if let value = cache.double("maxTemperature") { config.cache.maxTemperature = value }
            try cache.finish()
        }

        if var limit = try root.subsection("rateLimit") {
            if let value = limit.bool("enabled") { config.rateLimit.enabled = value }
            if let value = limit.int("requestsPerInterval") {
                config.rateLimit.requestsPerInterval = value
            }
            if let value = limit.double("interval") { config.rateLimit.interval = value }
            if let value = limit.int("burst") { config.rateLimit.burst = value }
            if let value = limit.int("maxTrackedSubjects") {
                config.rateLimit.maxTrackedSubjects = value
            }
            try limit.finish()
        }

        if var quarantine = try root.subsection("quarantine") {
            if let value = quarantine.bool("enabled") { config.quarantine.enabled = value }
            if let raw = quarantine.string("detail") {
                guard let detail = QuarantineDetail(rawValue: raw) else {
                    throw ConfigurationError.badValue("quarantine.detail", "unknown level '\(raw)'")
                }
                config.quarantine.detail = detail
            }
            if let value = quarantine.double("retention") { config.quarantine.retention = value }
            if let value = quarantine.double("nearMissBand") { config.quarantine.nearMissBand = value }
            if let path = quarantine.string("directory") {
                guard !path.isEmpty else {
                    throw ConfigurationError.badValue("quarantine.directory", "empty path")
                }
                config.quarantineDirectory = URL(fileURLWithPath: path)
            }
            try quarantine.finish()
        }

        if var sessions = try root.subsection("maskingSessions") {
            // Read even when disabled, so a prepared section does not fail with
            // unknown keys.
            let enabled = sessions.bool("enabled") ?? false
            var policy = MaskingSessionPolicy()
            if let value = sessions.double("timeToLive") { policy.timeToLive = value }
            if let value = sessions.double("extendedTimeToLive") {
                policy.extendedTimeToLive = value
            }
            if let value = sessions.int("maxSessions") { policy.maxSessions = value }
            try sessions.finish()
            if enabled { config.maskingSessions = policy }
        }

        if var embedder = try root.subsection("embedder") {
            if let raw = embedder.string("baseURL") {
                guard let url = URL(string: raw) else {
                    throw ConfigurationError.badValue("embedder.baseURL", "not a URL")
                }
                config.embedderBaseURL = url
            }
            if let value = embedder.string("path") { config.embedderPath = value }
            if let value = embedder.string("model") { config.embedderModel = value }
            if let value = embedder.double("timeout") { config.embedderTimeout = value }
            try embedder.finish()
        }
        // Environment only, like the upstream key.
        config.embedderAPIKey = environment["AIGATEWAY_EMBEDDER_API_KEY"]

        if var identity = try root.subsection("identity") {
            if let value = identity.bool("enabled") { config.identityEnabled = value }
            if let value = identity.bool("allowAnonymous") { config.identityAllowAnonymous = value }
            try identity.finish()
        }
        config.identitySecret = environment["AIGATEWAY_IDENTITY_SECRET"]

        if let raw = root.string("nextStage") {
            guard let url = URL(string: raw) else {
                throw ConfigurationError.badValue("nextStage", "not a URL")
            }
            config.nextStageURL = url
        }
        if let value = root.double("drainSeconds") { config.drainSeconds = value }
        try root.finish()

        // Fail closed: a silent fallback to anonymous would put all tenants in
        // one partition while the operator believes they are separated.
        if config.identityEnabled, (config.identitySecret ?? "").isEmpty {
            throw ConfigurationError.badValue(
                "identity", "enabled but AIGATEWAY_IDENTITY_SECRET is unset")
        }
        // A cache on a non-loopback bind without identity puts all callers in
        // one partition and would serve one caller's answer to another.
        if config.cache.enabled, !config.gateway.loopbackOnly, !config.identityEnabled {
            throw ConfigurationError.badValue(
                "cache", "enabled with a non-loopback bind and no identity — the cache "
                    + "would serve answers across unseparated callers; enable identity "
                    + "or bind to loopback")
        }

        return config
    }

    /// A file section that records which keys were read. `finish()` reports
    /// every other key as unknown, so no separate list of allowed keys exists.
    private struct Section {
        let name: String
        private let values: [String: Any]
        private var seen: Set<String> = []

        init(name: String, values: [String: Any]) {
            self.name = name
            self.values = values
        }

        mutating func int(_ key: String) -> Int? {
            seen.insert(key)
            return values[key] as? Int
        }

        mutating func double(_ key: String) -> Double? {
            seen.insert(key)
            return values[key] as? Double
        }

        mutating func bool(_ key: String) -> Bool? {
            seen.insert(key)
            return values[key] as? Bool
        }

        mutating func string(_ key: String) -> String? {
            seen.insert(key)
            return values[key] as? String
        }

        mutating func subsection(_ key: String) throws -> Section? {
            seen.insert(key)
            guard let value = values[key] else { return nil }
            guard let object = value as? [String: Any] else {
                throw ConfigurationError.malformed("'\(key)' is not an object")
            }
            return Section(name: key, values: object)
        }

        func finish() throws {
            let unknown = Set(values.keys).subtracting(seen)
            guard unknown.isEmpty else {
                throw ConfigurationError.unknownKeys(Array(unknown), section: name)
            }
        }
    }

    // MARK: - Assembly

    /// Builds the pipeline. Configuration switches stages on and off but never
    /// reorders them: the security-relevant order is fixed in `GatewayPipeline`.
    public func makePipeline(embedder: Embedder? = nil,
                             quarantineSink: QuarantineSink? = nil) -> GatewayPipeline {
        GatewayPipeline(
            // `baseDirectory: nil` keeps the vault, which maps placeholders to
            // original values, in memory. Persisting it is a host program decision.
            pii: pii ? PIIGate(policy: .gatewayDefault, baseDirectory: nil) : nil,
            malware: malware ? StructuralPayloadScanner() : nil,
            dlp: dlp ? DLPScanner() : nil,
            policy: policy,
            cache: cache.enabled ? SemanticCache(policy: cache) : nil,
            embedder: embedder,
            sessions: maskingSessions.map { MaskingSessionStore(policy: $0) },
            quarantine: quarantineSink.map { Quarantine(sink: $0, policy: quarantine) })
    }

    public func makeRateGuard() -> RateGuard? {
        rateLimit.enabled ? RateGuard(policy: rateLimit) : nil
    }

    /// The quarantine sink, or `nil` if quarantine is off.
    ///
    /// The default is the in-memory sink, so nothing reaches disk. Only an
    /// explicit `quarantine.directory` selects the file sink. Throws if the
    /// directory is not writable, so the failure surfaces at startup rather
    /// than as a lost sample.
    public func makeQuarantineSink() throws -> QuarantineSink? {
        guard quarantine.enabled else { return nil }
        guard let directory = quarantineDirectory else { return MemoryQuarantineSink() }
        return try FileQuarantineSink(directory: directory)
    }

    /// The embedder for the semantic cache, or `nil` (exact matches only).
    public func makeEmbedder() -> Embedder? {
        guard let url = embedderBaseURL else { return nil }
        return HTTPEmbedder(baseURL: url, path: embedderPath, model: embedderModel,
                            apiKey: embedderAPIKey, timeout: embedderTimeout)
    }

    /// The caller resolver. With identity off it is the anonymous resolver,
    /// which ignores identity headers so that no caller can pick a partition.
    /// With identity on, `parse` has already rejected a missing secret.
    public func makePrincipalResolver() -> PrincipalResolver {
        guard identityEnabled, let secret = identitySecret,
              let resolver = SharedSecretPrincipalResolver(
                secret: secret, allowAnonymous: identityAllowAnonymous)
        else { return AnonymousPrincipalResolver() }
        return resolver
    }
}
