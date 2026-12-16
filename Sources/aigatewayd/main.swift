// Copyright (c) 2026 Tommy Stellmacher
// SPDX-License-Identifier: Apache-2.0

import Foundation
import Dispatch
import GatewayCore
import GatewayServer
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Daemon
//
// The host program for the gateway library. It stays thin: read the
// configuration, wire the stages, handle signals, shut down gracefully.
// Security logic belongs in the library, where it is tested.
//
// Output goes to stderr as JSON lines. Audit and completion events are
// payload-free by construction, and nothing is added to them here.
//
// Helpers come first because top-level code in `main.swift` runs in source
// order.

/// Serializes log output. The daemon is thread-per-connection; without the
/// lock, concurrent writes would interleave into broken JSON lines.
let noteLock = NSLock()

func note(_ event: String, _ fields: [String: Any] = [:]) {
    var line = fields
    line["event"] = event
    var data = (try? JSONSerialization.data(withJSONObject: line, options: [.sortedKeys]))
        ?? Data(#"{"event":"log-encoding-failed"}"#.utf8)
    // Append the newline to the same `Data` so each line is a single write.
    data.append(0x0A)
    noteLock.lock()
    FileHandle.standardError.write(data)
    noteLock.unlock()
}

func fail(_ message: String) -> Never {
    note("startup-failed", ["error": message])
    exit(1)
}

// Both event types carry no payload and are only reshaped here. A field that
// carries prompt text would break that invariant.

func auditFields(_ event: AuditEvent) -> [String: Any] {
    [
        "correlation_id": event.correlationID,
        "subject": event.subject,
        "tenant": event.tenant ?? "-",
        "model": event.model ?? "-",
        "disposition": event.disposition.rawValue,
        "risk_score": event.riskScore,
        "rules": event.ruleIDs.map(\.rawValue),
        "categories": event.categories.map(\.rawValue),
        "content_bytes": event.contentBytes,
        "total_ms": event.totalMilliseconds,
        "degraded": event.degraded,
    ]
}

func completionFields(_ event: CompletionEvent) -> [String: Any] {
    var fields: [String: Any] = [
        "correlation_id": event.correlationID,
        "subject": event.subject,
        "model": event.model,
        "upstream_ms": event.upstreamMilliseconds,
        "streamed": event.streamed,
        "status": event.status,
        "cache_hit": event.cacheHit,
    ]
    // No usage report from the provider means no fields; a 0 would be an
    // invented cost figure.
    if let usage = event.usage {
        fields["prompt_tokens"] = usage.promptTokens
        fields["completion_tokens"] = usage.completionTokens
    }
    return fields
}

// MARK: - Invocation

let arguments = CommandLine.arguments

if arguments.contains("--help") || arguments.contains("-h") {
    print("""
    Usage: aigatewayd [--config <path>]

    Without options the gateway listens on 127.0.0.1:8080 and forwards to
    Ollama at http://127.0.0.1:11434.

      --config <path>   JSON configuration file (also: AIGATEWAY_CONFIG)
      -h, --help        Show this text

    Every setting can also be given as an environment variable named
    AIGATEWAY_<SECTION>_<KEY>, which takes precedence over the file.
    Credentials are read from the environment only:
    AIGATEWAY_UPSTREAM_API_KEY, AIGATEWAY_EMBEDDER_API_KEY and
    AIGATEWAY_IDENTITY_SECRET. See .env.example and docs/configuration.md.

    SIGTERM and SIGINT stop accepting connections, let requests in flight
    finish and then exit.
    """)
    exit(0)
}

// An unknown argument is an error, like an unknown configuration key:
// silently ignored, the daemon would run with defaults while the operator
// believes an option is set (for example a mistyped `--confg`).
var consumedValueIndex = -1
if let index = arguments.firstIndex(of: "--config") { consumedValueIndex = index + 1 }
for (index, argument) in arguments.enumerated().dropFirst() {
    if argument == "--config" || index == consumedValueIndex { continue }
    fail("unknown argument '\(argument)', see --help")
}

var configurationPath: String?
if let index = arguments.firstIndex(of: "--config") {
    guard index + 1 < arguments.count else { fail("--config needs a path") }
    configurationPath = arguments[index + 1]
}

let configuration: DaemonConfiguration
do {
    configuration = try DaemonConfiguration.load(path: configurationPath)
} catch {
    fail("\(error)")
}

// MARK: - Wiring

// A quarantine sink that cannot be created (directory not writable) stops
// startup instead of silently losing samples.
let quarantineSink: QuarantineSink?
do {
    quarantineSink = try configuration.makeQuarantineSink()
} catch {
    fail("\(error)")
}

let pipeline = configuration.makePipeline(
    embedder: configuration.makeEmbedder(),
    quarantineSink: quarantineSink)
let rateGuard = configuration.makeRateGuard()

// Proxy mode or stage mode. Stage mode only swaps in a `StageDownstream`; the
// firewall is the same in both.
let principals = configuration.makePrincipalResolver()
let service: GatewayService
if let next = configuration.nextStageURL {
    service = GatewayService(
        configuration: configuration.gateway,
        pipeline: pipeline,
        downstream: StageDownstream(
            url: next,
            client: UpstreamClient(timeout: configuration.gateway.upstreamTimeoutSeconds)),
        principals: principals,
        rateGuard: rateGuard,
        onAudit: { note("audit", auditFields($0)) },
        onCompletion: { note("completion", completionFields($0)) })
} else {
    service = GatewayService(
        configuration: configuration.gateway,
        pipeline: pipeline,
        principals: principals,
        rateGuard: rateGuard,
        onAudit: { note("audit", auditFields($0)) },
        onCompletion: { note("completion", completionFields($0)) })
}

do {
    try service.start()
} catch {
    fail("\(error)")
}

note("started", [
    "port": Int(configuration.gateway.port),
    "loopback_only": configuration.gateway.loopbackOnly,
    "target": configuration.nextStageURL?.absoluteString
        ?? configuration.gateway.upstreamBaseURL.absoluteString,
    "stages": [
        "malware": configuration.malware,
        "secrets": configuration.secrets,
        "pii": configuration.pii,
        "dlp": configuration.dlp,
    ],
    "cache": configuration.cache.enabled,
    "rate_limit": configuration.rateLimit.enabled,
])

// MARK: - Graceful shutdown
//
// The default SIGTERM action would end the process in the middle of a request
// whose model call is already paid for. The signals are ignored and handled
// by a `DispatchSourceSignal`, which fires in regular program flow and may do
// what a signal handler may not (allocate, take locks, wait).

let stopped = DispatchSemaphore(value: 0)

// The sources must stay referenced: a released `DispatchSourceSignal` stops
// firing.
let signalSources: [DispatchSourceSignal] = [SIGTERM, SIGINT].map { number in
    signal(number, SIG_IGN)
    let source = DispatchSource.makeSignalSource(signal: number, queue: .global())
    source.setEventHandler {
        note("signal", ["signal": Int(number)])
        stopped.signal()
    }
    source.resume()
    return source
}

stopped.wait()

note("stopping", ["drain_seconds": configuration.drainSeconds,
                  "sources": signalSources.count])
let drained = service.stop(drainSeconds: configuration.drainSeconds)

// Final sweep of the file sink, which otherwise sweeps only before a write
// and would leave expired samples on disk after exit. The semaphore bridges
// this synchronous code to the sink actor.
if let fileSink = quarantineSink as? FileQuarantineSink {
    let sinkDone = DispatchSemaphore(value: 0)
    Task {
        await fileSink.sweep()
        // Lost samples are an operational problem (full disk, revoked
        // permissions) and belong in the log, not only in the counter.
        let failed = await fileSink.failedWriteCount()
        if failed > 0 {
            note("quarantine-write-failures", ["count": failed])
        }
        sinkDone.signal()
    }
    sinkDone.wait()
}

// Report the drain result instead of claiming a clean stop: `false` marks the
// runs in which requests were cut off.
note("stopped", ["drained": drained])
exit(drained ? 0 : 1)
