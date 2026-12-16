// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import GatewayCore
import InputFirewall

// MARK: - Daemon configuration
//
// Builds the gateway components from a JSON file and environment variables.
// It lives in `GatewayServer` so that host programs can use it and tests need
// no process.
//
// Precedence: defaults, then the file, then the environment. Every key has a
// variable named `AIGATEWAY_<SECTION>_<KEY>`. Credentials come from the
// environment only: configuration files end up in version control, backups
// and bug reports. Unknown keys and values of the wrong type are errors, so
// a setting cannot be silently ignored.

public struct DaemonConfiguration: Sendable {

    public var gateway: GatewayConfiguration
    public var policy: GatewayPolicy
    /// Redact credentials before PII masking.
    public var secrets: Bool
    public var pii: Bool
    /// Classification and internal URL rules. Credentials are covered by
    /// `secrets`.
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
                secrets: Bool = true,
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
        self.secrets = secrets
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

    /// Variable that names the configuration file when no path is passed.
    public static let configPathVariable = "AIGATEWAY_CONFIG"

    /// Every environment variable the configuration reads, sorted.
    public static let environmentVariableNames: [String] = {
        let source = EnvironmentSource([:])
        _ = try? parse(Data("{}".utf8), source: source)
        return Array(Set(source.consulted + [configPathVariable])).sorted()
    }()

    /// Loads the configuration for a daemon start: the file at `path`, or the
    /// one named by `AIGATEWAY_CONFIG`, or defaults. The environment is applied
    /// in all three cases.
    public static func load(path: String?,
                            environment: [String: String] = ProcessInfo.processInfo.environment)
    throws -> DaemonConfiguration {
        let fromEnvironment = environment[configPathVariable].flatMap { $0.isEmpty ? nil : $0 }
        guard let file = path ?? fromEnvironment else {
            return try parse(Data("{}".utf8), environment: environment)
        }
        return try load(contentsOf: URL(fileURLWithPath: file), environment: environment)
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
        try parse(data, source: EnvironmentSource(environment))
    }

    private static func parse(_ data: Data,
                              source: EnvironmentSource) throws -> DaemonConfiguration {
        guard let document = try? JSONDecoder().decode(JSONValue.self, from: data) else {
            throw ConfigurationError.malformed("not valid JSON")
        }
        guard case .object(let rootObject) = document else {
            throw ConfigurationError.malformed("top level is not a JSON object")
        }
        var config = DaemonConfiguration()
        var root = Section(name: "root", prefix: "AIGATEWAY_", values: rootObject, source: source)

        var server = try root.subsection("server")
        if let port = try server.int("port") {
            guard (1...65_535).contains(port) else {
                throw ConfigurationError.badValue("server.port", "outside 1...65535")
            }
            config.gateway.port = UInt16(port)
        }
        if let loopback = try server.bool("loopbackOnly") { config.gateway.loopbackOnly = loopback }
        if let name = try server.string("upstream") {
            guard let kind = ProviderKind(rawValue: name) else {
                throw ConfigurationError.badValue("server.upstream", "unknown provider '\(name)'")
            }
            config.gateway.upstream = kind
        }
        if let raw = try server.string("upstreamBaseURL") {
            guard let url = URL(string: raw) else {
                throw ConfigurationError.badValue("server.upstreamBaseURL", "not a URL")
            }
            config.gateway.upstreamBaseURL = url
        }
        if let bytes = try server.int("maxBodyBytes") { config.gateway.maxBodyBytes = bytes }
        if let debug = try server.bool("debugErrorDetails") {
            config.gateway.debugErrorDetails = debug
        }
        if let value = try server.int("readTimeoutSeconds") {
            config.gateway.readTimeoutSeconds = value
        }
        if let value = try server.int("maxConcurrentConnections") {
            config.gateway.maxConcurrentConnections = value
        }
        if let value = try server.double("upstreamTimeoutSeconds") {
            config.gateway.upstreamTimeoutSeconds = value
        }
        try server.finish()

        // Environment only. An `apiKey` in the file fails as an unknown key.
        config.gateway.apiKey = source.value("AIGATEWAY_UPSTREAM_API_KEY")

        var policy = try root.subsection("policy")
        if let value = try policy.double("blockThreshold") { config.policy.blockThreshold = value }
        if let value = try policy.int("maxInputBytes") { config.policy.maxInputBytes = value }
        if let value = try policy.int("maxMessages") { config.policy.maxMessages = value }
        if let value = try policy.double("stageBudgetMilliseconds") {
            config.policy.stageBudgetMilliseconds = value
        }
        if let value = try policy.bool("failClosed") {
            config.policy.failureMode = value ? .failClosed : .failOpen
        }
        if let value = try policy.bool("capClientSystemTrust") {
            config.policy.capClientSystemTrust = value
        }
        try policy.finish()

        var stages = try root.subsection("stages")
        if let value = try stages.bool("malware") { config.malware = value }
        if let value = try stages.bool("secrets") { config.secrets = value }
        if let value = try stages.bool("pii") { config.pii = value }
        if let value = try stages.bool("dlp") { config.dlp = value }
        try stages.finish()

        var cache = try root.subsection("cache")
        if let value = try cache.bool("enabled") { config.cache.enabled = value }
        if let value = try cache.double("timeToLive") { config.cache.timeToLive = value }
        if let value = try cache.int("maxEntries") { config.cache.maxEntries = value }
        if let value = try cache.int("maxEntriesPerPartition") {
            config.cache.maxEntriesPerPartition = value
        }
        if let value = try cache.double("similarityThreshold") {
            config.cache.similarityThreshold = value
        }
        if let value = try cache.double("maxTemperature") { config.cache.maxTemperature = value }
        try cache.finish()

        var limit = try root.subsection("rateLimit")
        if let value = try limit.bool("enabled") { config.rateLimit.enabled = value }
        if let value = try limit.int("requestsPerInterval") {
            config.rateLimit.requestsPerInterval = value
        }
        if let value = try limit.double("interval") { config.rateLimit.interval = value }
        if let value = try limit.int("burst") { config.rateLimit.burst = value }
        if let value = try limit.int("maxTrackedSubjects") {
            config.rateLimit.maxTrackedSubjects = value
        }
        try limit.finish()

        var quarantine = try root.subsection("quarantine")
        if let value = try quarantine.bool("enabled") { config.quarantine.enabled = value }
        if let raw = try quarantine.string("detail") {
            guard let detail = QuarantineDetail(rawValue: raw) else {
                throw ConfigurationError.badValue("quarantine.detail", "unknown level '\(raw)'")
            }
            config.quarantine.detail = detail
        }
        if let value = try quarantine.double("retention") { config.quarantine.retention = value }
        if let value = try quarantine.double("nearMissBand") {
            config.quarantine.nearMissBand = value
        }
        if let path = try quarantine.string("directory") {
            guard !path.isEmpty else {
                throw ConfigurationError.badValue("quarantine.directory", "empty path")
            }
            config.quarantineDirectory = URL(fileURLWithPath: path)
        }
        try quarantine.finish()

        // The values are read even when the store is disabled, so that they
        // are validated either way.
        var sessions = try root.subsection("maskingSessions")
        let sessionsEnabled = try sessions.bool("enabled") ?? false
        var sessionPolicy = MaskingSessionPolicy()
        if let value = try sessions.double("timeToLive") { sessionPolicy.timeToLive = value }
        if let value = try sessions.double("extendedTimeToLive") {
            sessionPolicy.extendedTimeToLive = value
        }
        if let value = try sessions.int("maxSessions") { sessionPolicy.maxSessions = value }
        try sessions.finish()
        if sessionsEnabled { config.maskingSessions = sessionPolicy }

        var embedder = try root.subsection("embedder")
        if let raw = try embedder.string("baseURL") {
            guard let url = URL(string: raw) else {
                throw ConfigurationError.badValue("embedder.baseURL", "not a URL")
            }
            config.embedderBaseURL = url
        }
        if let value = try embedder.string("path") { config.embedderPath = value }
        if let value = try embedder.string("model") { config.embedderModel = value }
        if let value = try embedder.double("timeout") { config.embedderTimeout = value }
        try embedder.finish()
        config.embedderAPIKey = source.value("AIGATEWAY_EMBEDDER_API_KEY")

        var identity = try root.subsection("identity")
        if let value = try identity.bool("enabled") { config.identityEnabled = value }
        if let value = try identity.bool("allowAnonymous") { config.identityAllowAnonymous = value }
        try identity.finish()
        config.identitySecret = source.value("AIGATEWAY_IDENTITY_SECRET")

        if let raw = try root.string("nextStage") {
            guard let url = URL(string: raw) else {
                throw ConfigurationError.badValue("nextStage", "not a URL")
            }
            config.nextStageURL = url
        }
        if let value = try root.double("drainSeconds") { config.drainSeconds = value }
        try root.finish()

        // Fail closed: a silent fallback to anonymous would put all tenants in
        // one partition while the operator believes they are separated.
        if config.identityEnabled, config.identitySecret == nil {
            throw ConfigurationError.badValue(
                "identity", "enabled but AIGATEWAY_IDENTITY_SECRET is unset")
        }
        // A cache on a non-loopback bind without identity puts all callers in
        // one partition and would serve one caller's answer to another.
        if config.cache.enabled, !config.gateway.loopbackOnly, !config.identityEnabled {
            throw ConfigurationError.badValue(
                "cache", "enabled with a non-loopback bind and no identity: all callers "
                    + "would share cached answers; enable identity or bind to loopback")
        }

        return config
    }

    /// A JSON value with its type kept apart: a number is never read as a
    /// boolean and a string never as a number, on every platform.
    private enum JSONValue: Decodable {
        case bool(Bool)
        case int(Int)
        case double(Double)
        case string(String)
        case object([String: JSONValue])
        case other

        init(from decoder: Decoder) throws {
            let container = try decoder.singleValueContainer()
            if container.decodeNil() {
                self = .other
            } else if let value = try? container.decode(Bool.self) {
                self = .bool(value)
            } else if let value = try? container.decode(Int.self) {
                self = .int(value)
            } else if let value = try? container.decode(Double.self) {
                self = .double(value)
            } else if let value = try? container.decode(String.self) {
                self = .string(value)
            } else if let value = try? container.decode([String: JSONValue].self) {
                self = .object(value)
            } else {
                _ = try container.decode([JSONValue].self)
                self = .other
            }
        }
    }

    /// The environment as a configuration source. It records the variables it
    /// was asked for, which is how `environmentVariableNames` is derived.
    private final class EnvironmentSource {
        private let values: [String: String]
        private(set) var consulted: [String] = []

        init(_ values: [String: String]) {
            self.values = values
        }

        /// The value of a variable. An empty value counts as not set.
        func value(_ name: String) -> String? {
            consulted.append(name)
            guard let value = values[name], !value.isEmpty else { return nil }
            return value
        }

        /// `maxEntriesPerPartition` becomes `MAX_ENTRIES_PER_PARTITION`,
        /// `baseURL` becomes `BASE_URL`.
        static func upperSnakeCase(_ key: String) -> String {
            let characters = Array(key)
            var result = ""
            for (index, character) in characters.enumerated() {
                if character.isUppercase, index > 0 {
                    let afterLowercase = characters[index - 1].isLowercase
                    let beforeLowercase = index + 1 < characters.count
                        && characters[index + 1].isLowercase
                    if afterLowercase || beforeLowercase { result.append("_") }
                }
                result.append(contentsOf: character.uppercased())
            }
            return result
        }
    }

    /// A section of the configuration. Each read prefers the environment over
    /// the file and records the key. `finish()` reports
    /// every file key that was not read as unknown, so no separate list of
    /// allowed keys exists.
    private struct Section {
        let name: String
        private let prefix: String
        private let values: [String: JSONValue]
        private let source: EnvironmentSource
        private var seen: Set<String> = []

        init(name: String, prefix: String, values: [String: JSONValue], source: EnvironmentSource) {
            self.name = name
            self.prefix = prefix
            self.values = values
            self.source = source
        }

        mutating func int(_ key: String) throws -> Int? {
            try read(key, expecting: "an integer", text: { Int($0) }, json: { value in
                switch value {
                case .int(let number): return number
                case .double(let number) where number == number.rounded() && abs(number) < 1e15:
                    return Int(number)
                default: return nil
                }
            })
        }

        mutating func double(_ key: String) throws -> Double? {
            try read(key, expecting: "a number", text: { text in
                Double(text).flatMap { $0.isFinite ? $0 : nil }
            }, json: { value in
                switch value {
                case .int(let number): return Double(number)
                case .double(let number): return number
                default: return nil
                }
            })
        }

        mutating func bool(_ key: String) throws -> Bool? {
            try read(key, expecting: "true or false", text: { text in
                switch text.lowercased() {
                case "true", "1", "yes", "on": return true
                case "false", "0", "no", "off": return false
                default: return nil
                }
            }, json: { value in
                if case .bool(let flag) = value { return flag }
                return nil
            })
        }

        mutating func string(_ key: String) throws -> String? {
            try read(key, expecting: "a string", text: { $0 }, json: { value in
                if case .string(let text) = value { return text }
                return nil
            })
        }

        /// The section stored under `key`. A missing section is empty, so its
        /// settings can still come from the environment.
        mutating func subsection(_ key: String) throws -> Section {
            seen.insert(key)
            let nested = prefix + EnvironmentSource.upperSnakeCase(key) + "_"
            switch values[key] {
            case nil:
                return Section(name: key, prefix: nested, values: [:], source: source)
            case .object(let object):
                return Section(name: key, prefix: nested, values: object, source: source)
            default:
                throw ConfigurationError.malformed("'\(key)' is not an object")
            }
        }

        func finish() throws {
            let unknown = Set(values.keys).subtracting(seen)
            guard unknown.isEmpty else {
                throw ConfigurationError.unknownKeys(Array(unknown), section: name)
            }
        }

        private mutating func read<Value>(_ key: String,
                                          expecting expected: String,
                                          text: (String) -> Value?,
                                          json: (JSONValue) -> Value?) throws -> Value? {
            seen.insert(key)
            // The file value is checked even when a variable overrides it, so
            // a broken file does not go unnoticed until the variable is gone.
            var fromFile: Value?
            if let stored = values[key] {
                guard let value = json(stored) else {
                    let path = name == "root" ? key : "\(name).\(key)"
                    throw ConfigurationError.badValue(path, "expected \(expected)")
                }
                fromFile = value
            }
            let variable = prefix + EnvironmentSource.upperSnakeCase(key)
            if let raw = source.value(variable) {
                guard let value = text(raw) else {
                    throw ConfigurationError.badValue(variable, "expected \(expected)")
                }
                return value
            }
            return fromFile
        }
    }

    // MARK: - Assembly

    /// Builds the pipeline. Configuration switches stages on and off but never
    /// reorders them: the security-relevant order is fixed in `GatewayPipeline`.
    public func makePipeline(embedder: Embedder? = nil,
                             quarantineSink: QuarantineSink? = nil) -> GatewayPipeline {
        GatewayPipeline(
            secrets: secrets ? .secrets : nil,
            // `baseDirectory: nil` keeps the vaults, which map placeholders to
            // original values, in memory. Persisting them is a host program
            // decision. The gate builds one vault per cache partition.
            pii: pii ? PIIGate(policy: .gatewayDefault, baseDirectory: nil) : nil,
            malware: malware ? StructuralPayloadScanner() : nil,
            dlp: dlp ? DLPScanner(rules: DLPScanner.policyRules) : nil,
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
