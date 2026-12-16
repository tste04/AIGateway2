# Contributing

Issues, ideas and pull requests are welcome.

## License of contributions

AI Gateway is licensed under the [Apache License 2.0](LICENSE). By submitting a
contribution you agree that it is provided under the same license (section 5
of the license). You keep your copyright. There is no CLA.

## Development

Requirements: Swift 5.10 or later on macOS 12+ or Linux.

```bash
swift build          # debug build
swift test           # all tests
Scripts/lint.sh      # license headers, whitespace, example files
```

- Tests need no credentials and no network beyond loopback sockets, and they
  must stay that way. Narrow a run with `swift test --filter InputFirewallTests`
  (target) or `--filter InputFirewallTests.PIIRoundTripTests/testName`.
- Tests must be deterministic. Do not depend on an order that Swift does not
  guarantee, such as iteration over a `Dictionary` or `Set`.
- The redaction tests use made-up values in the format of real credentials. A
  value that GitHub secret scanning reports goes into
  `Tests/GatewayServerTests/SecretRedactionTests.swift`, which
  `.github/secret_scanning.yml` excludes from scanning.
- CI builds and tests on Linux and macOS for pull requests and for pushes to
  `main`. Both platforms matter because the code branches on
  `canImport(Darwin)` for the socket write path and on `FoundationNetworking`.
- The executable is `aigatewayd`. Configuration is described in the
  [README](README.md#configuration) and in
  [docs/configuration.md](docs/configuration.md).

## Pull requests

- Keep a pull request to one topic and describe what changes and why.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org)
  (`fix:`, `feat:`, `docs:`, `test:`, `refactor:`, `ci:`, `chore:`), written in
  English and in the imperative.
- Add or update tests for behavior changes.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under "Unreleased" for anything a
  user would notice.
- The design rules are in [docs/architecture.md](docs/architecture.md). A
  change that contradicts one of them updates that file in the same pull
  request and states the reason.

## Invariants

Pull requests that break one of these are declined.

- Foundation is the only dependency.
- Audit events never carry payload: rule IDs, categories, sizes and timings,
  but no prompt text and no match excerpts, not even for debugging.
- Rule IDs are stable (see [docs/rules.md](docs/rules.md)). Adding an ID is
  fine, changing one is a breaking change. Finding messages may be reworded.
- Scanners detect, the policy decides. A `ContentScanner` returns findings and
  a score and never blocks. Thresholds stay in `GatewayPolicy`.
- The pipeline order is fixed: rate guard, size guard, malware, injection,
  secret redaction, PII masking, DLP, cache lookup, upstream. Masking stays
  before the cache key is built, and the cache lookup stays after the firewall
  stages.
- Placeholders, cache entries and masking sessions never cross a cache
  partition.
- Normalization is for detection only. What is forwarded is the sanitized
  text, never the normalized surface.
- Fail closed. In `SourceTrustResolver` an unknown source type resolves to
  `untrusted`.
- PII findings do not block. The density guard with
  `onDensityExceeded: abstain` is the only exception.
- No hand-written TLS or cryptography.
- Identity claims are not trusted on their own. The default resolver ignores
  identity headers, and a claim without a valid secret gets 401.
- The cache stores masked responses and never blocks a request.
- Payload is retained only through `QuarantineSink`, which is off by default.
  If `masked` is requested and no PII stage is configured, the entry falls
  back to `counts`.
- Masking sessions stay in memory. A missing session is never resolved from
  the vault.

## Conventions

- Every source file starts with the copyright line and
  `// SPDX-License-Identifier: Apache-2.0`.
- Code, comments and documentation are written in English.
- Comments explain why, not what. Describe the current behavior, not how the
  code got there. History belongs in commit messages.
- Tests use XCTest and are grouped by behavior. PII tests use
  `baseDirectory: nil` (in-memory vault) unless they test persistence.
- Shared mutable state lives in an actor or behind a lock. Types that cross
  concurrency domains are `Sendable`.
