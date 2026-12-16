# Changelog

Notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). There are no tagged
releases yet.

## Unreleased

### Added

- Every setting can be given as an environment variable
  (`AIGATEWAY_<SECTION>_<KEY>`). Environment variables override the JSON file.
  `.env.example` lists all of them.
- `AIGATEWAY_CONFIG` as an alternative to `--config`.
- Secret redaction as its own stage (`stages.secrets`), enabled by default.
- `Dockerfile` and a Compose example with Ollama.
- `docs/architecture.md`, `docs/configuration.md`, `docs/api.md` and
  `docs/rules.md`.
- Lint script (`Scripts/lint.sh`) and CI jobs for lint, Swift 6.4 and the
  Docker image.

### Changed

- `stages.dlp` now controls only the classification and internal URL rules.
  Credential redaction is controlled by `stages.secrets`.
- Configuration values of the wrong type are startup errors. They used to be
  ignored, which left the default in effect.
- Credentials from the environment are read even when no configuration file
  is given.
- Ollama requests with `images` in a message are rejected with 400. They used
  to be forwarded without the images.
- `server.upstreamTimeoutSeconds` also applies to the call to the next stage
  in stage mode.
- The example configuration files use the code defaults for `maxInputBytes`
  and `maxMessages`.
- README, documentation, source comments, test messages and the `--help` text
  are in English.

### Fixed

- Credentials are redacted before PII masking. Previously the PII stage could
  replace part of a token, so that the secret pattern no longer matched and
  the rest of the token was forwarded.
- The private key rule (`SEC-001`, `DLP-010`) covers the whole key block. It
  used to replace only the BEGIN line and forward the key material.
- PII placeholders are kept per cache partition. All callers used to share
  one vault, so a name sent by one tenant could be recognized and restored in
  the requests of another.
- Quarantine samples with detail `masked` have credentials redacted.
- 400 responses carry a readable message instead of the internal error name.

### Removed

- `docs/DECISIONS.md`, replaced by `docs/architecture.md`.
