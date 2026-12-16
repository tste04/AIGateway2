# AI Gateway

AI Gateway is an HTTP proxy that sits between an application and an LLM API
(OpenAI, Anthropic or Ollama) and blocks prompt injection, redacts credentials
and masks personal data before a request leaves your network.

[![CI](https://github.com/tste04/AIGateway2/actions/workflows/ci.yml/badge.svg)](https://github.com/tste04/AIGateway2/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

## Features

- Accepts chat requests in the OpenAI (`/v1/chat/completions`), Anthropic
  (`/v1/messages`) and Ollama (`/api/chat`) formats and forwards them to one
  configured upstream in any of the three formats, with or without streaming.
- Detects prompt injection in English and German, including text hidden with
  invisible characters, homoglyphs, letter spacing or Base64. Blocked requests
  get a 403. Tool results are scanned more strictly than system messages.
- Replaces credentials with `[SECRET]`: private key blocks, AWS access key
  IDs, GitHub, GitLab, Slack, Google, npm and Hugging Face tokens, Stripe live
  keys, JWTs, `sk-...` keys and quoted password assignments. A message with
  two or more different kinds of credentials is blocked instead.
- Masks personal data (names, email addresses, phone numbers, IBANs, postal
  addresses) with placeholders such as `[Person-1]` and restores the original
  values in the response, including streamed responses. The patterns target
  German-language text.
- Optional response cache: exact matches out of the box, semantic matches
  with an embedding service. Cache entries and PII placeholders are separated
  by tenant and scopes.
- Optional rate limit per caller (429 with `Retry-After`).
- Optional DLP rules: records classification markers, redacts internal URLs.
- Writes one JSON log line per decision and per completed request, without
  prompt or response text. Each processed request gets an `X-Correlation-ID`
  response header that links it to its log lines.
- One binary with no dependencies besides Foundation. Runs on Linux and macOS.

Not supported: TLS and user authentication (use a reverse proxy), routing
between several providers, retries, tool calling, images and other non-text
content. Requests with tool definitions, a forced response format or binary
content are rejected with a 400 instead of being forwarded without those
parts. Only `model`, `messages`, `stream`, `temperature` and `max_tokens` are
forwarded, and of a message only its role and text. The details are in
[docs/api.md](docs/api.md#chat-requests).

## Quickstart

Both variants assume the default upstream, an [Ollama](https://ollama.com)
instance. For OpenAI or Anthropic see [Configuration](#configuration).

### Local

Requires Swift 5.10 or later and Ollama on `127.0.0.1:11434`.

```bash
git clone https://github.com/tste04/AIGateway2.git
cd AIGateway2
swift build -c release
.build/release/aigatewayd
```

### Docker

Starts the gateway together with Ollama.

```bash
git clone https://github.com/tste04/AIGateway2.git
cd AIGateway2
docker compose up -d --build
docker compose exec ollama ollama pull llama3.2
```

### Send a request

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"llama3.2","messages":[{"role":"user","content":"Write a short reply to Dr. Anna Schmidt, anna.schmidt@example.org"}]}'
```

The upstream receives `[Person-1]` and `[Mail-1]` instead of the name and the
address. The response you get back contains the original values.

## Configuration

All settings have defaults. Change them with environment variables, with a
JSON file (`--config <path>`), or both. Environment variables win. Unknown
keys and values of the wrong type stop the daemon at startup.

[`.env.example`](.env.example) lists every variable with its default, and
[docs/configuration.md](docs/configuration.md) describes the JSON file,
validation and common setups.

Example for OpenAI as upstream:

```bash
export AIGATEWAY_SERVER_UPSTREAM=openai
export AIGATEWAY_SERVER_UPSTREAM_BASE_URL=https://api.openai.com
export AIGATEWAY_UPSTREAM_API_KEY=...
.build/release/aigatewayd
```

The gateway has no TLS and does not authenticate users. Keep the default
loopback bind or put a reverse proxy in front.

### Credentials

Read from the environment only. There are no keys for them in the JSON file.

| Variable | Description |
|---|---|
| `AIGATEWAY_UPSTREAM_API_KEY` | API key sent to the upstream provider |
| `AIGATEWAY_EMBEDDER_API_KEY` | API key for the embedding service, if it needs one |
| `AIGATEWAY_IDENTITY_SECRET` | Shared secret expected in `x-gateway-auth`. Required when identity is enabled |

### General

| Variable | Default | Description |
|---|---|---|
| `AIGATEWAY_CONFIG` | | Path to a JSON configuration file, same as `--config` |
| `AIGATEWAY_NEXT_STAGE` | | URL of a downstream service that receives the masked request and the verdict instead of a provider |
| `AIGATEWAY_DRAIN_SECONDS` | `15` | Seconds to wait for running requests on shutdown |

### Server

| Variable | Default | Description |
|---|---|---|
| `AIGATEWAY_SERVER_PORT` | `8080` | TCP port |
| `AIGATEWAY_SERVER_LOOPBACK_ONLY` | `true` | `true` binds to 127.0.0.1, `false` to all IPv4 interfaces. The Docker image sets `false` |
| `AIGATEWAY_SERVER_UPSTREAM` | `ollama` | Upstream API format: `openai`, `anthropic` or `ollama` |
| `AIGATEWAY_SERVER_UPSTREAM_BASE_URL` | `http://127.0.0.1:11434` | Base URL of the upstream API |
| `AIGATEWAY_SERVER_UPSTREAM_TIMEOUT_SECONDS` | `120` | Seconds to wait for the response of the upstream or the next stage |
| `AIGATEWAY_SERVER_MAX_BODY_BYTES` | `1000000` | Largest accepted request body (413 above) |
| `AIGATEWAY_SERVER_READ_TIMEOUT_SECONDS` | `30` | Seconds a client may take to send its request |
| `AIGATEWAY_SERVER_MAX_CONCURRENT_CONNECTIONS` | `64` | Connections handled at the same time (503 above) |
| `AIGATEWAY_SERVER_DEBUG_ERROR_DETAILS` | `false` | Include rule IDs and upstream details in error responses |

### Policy

| Variable | Default | Description |
|---|---|---|
| `AIGATEWAY_POLICY_BLOCK_THRESHOLD` | `0.7` | Risk score from 0 to 1 at which a request is blocked |
| `AIGATEWAY_POLICY_MAX_INPUT_BYTES` | `1000000` | Largest accepted prompt, counted over all messages |
| `AIGATEWAY_POLICY_MAX_MESSAGES` | `1000` | Largest accepted number of messages |
| `AIGATEWAY_POLICY_STAGE_BUDGET_MILLISECONDS` | `50` | Time budget of a firewall stage |
| `AIGATEWAY_POLICY_FAIL_CLOSED` | `true` | Block when a stage exceeds its budget |
| `AIGATEWAY_POLICY_CAP_CLIENT_SYSTEM_TRUST` | `false` | Scan client-supplied system messages like user messages |

### Stages

| Variable | Default | Description |
|---|---|---|
| `AIGATEWAY_STAGES_MALWARE` | `true` | Structural checks on attachments (library API only) |
| `AIGATEWAY_STAGES_SECRETS` | `true` | Replace credentials with `[SECRET]` |
| `AIGATEWAY_STAGES_PII` | `true` | Mask personal data and restore it in the response |
| `AIGATEWAY_STAGES_DLP` | `false` | Record classification markers, redact internal URLs |

Injection detection is always on.

### Response cache

| Variable | Default | Description |
|---|---|---|
| `AIGATEWAY_CACHE_ENABLED` | `false` | Serve repeated requests from memory |
| `AIGATEWAY_CACHE_TIME_TO_LIVE` | `3600` | Lifetime of an entry in seconds |
| `AIGATEWAY_CACHE_MAX_ENTRIES` | `1000` | Entries kept in total |
| `AIGATEWAY_CACHE_MAX_ENTRIES_PER_PARTITION` | `200` | Entries kept per tenant and scope set |
| `AIGATEWAY_CACHE_SIMILARITY_THRESHOLD` | `0.95` | Cosine similarity required for a semantic hit |
| `AIGATEWAY_CACHE_MAX_TEMPERATURE` | `0.3` | Requests with a higher temperature are not cached |
| `AIGATEWAY_EMBEDDER_BASE_URL` | | Embedding service for semantic hits. Unset: exact hits only |
| `AIGATEWAY_EMBEDDER_PATH` | `api/embeddings` | Request path of the embedding service |
| `AIGATEWAY_EMBEDDER_MODEL` | `nomic-embed-text` | Embedding model |
| `AIGATEWAY_EMBEDDER_TIMEOUT` | `2` | Seconds to wait for an embedding |

### Rate limit and identity

| Variable | Default | Description |
|---|---|---|
| `AIGATEWAY_RATE_LIMIT_ENABLED` | `false` | Limit requests per caller |
| `AIGATEWAY_RATE_LIMIT_REQUESTS_PER_INTERVAL` | `60` | Requests allowed per interval |
| `AIGATEWAY_RATE_LIMIT_INTERVAL` | `60` | Interval in seconds |
| `AIGATEWAY_RATE_LIMIT_BURST` | `10` | Requests a caller may send at once |
| `AIGATEWAY_RATE_LIMIT_MAX_TRACKED_SUBJECTS` | `10000` | Callers tracked at the same time |
| `AIGATEWAY_IDENTITY_ENABLED` | `false` | Accept the `x-gateway-*` identity headers from requests that carry the shared secret |
| `AIGATEWAY_IDENTITY_ALLOW_ANONYMOUS` | `true` | Process requests without the shared secret as anonymous. `false` answers them with 401 |

Without identity all callers are one anonymous caller: they share one rate
limit, one cache partition and one set of PII placeholders. A name that one
caller sent can then be recognized, and restored, in another caller's request.

### Quarantine and masking sessions

| Variable | Default | Description |
|---|---|---|
| `AIGATEWAY_QUARANTINE_ENABLED` | `false` | Keep samples of blocked and nearly blocked requests |
| `AIGATEWAY_QUARANTINE_DETAIL` | `counts` | `counts` (rule IDs and metadata, no text), `masked` (text with credentials and PII replaced) or `raw` |
| `AIGATEWAY_QUARANTINE_RETENTION` | `604800` | Retention in seconds |
| `AIGATEWAY_QUARANTINE_NEAR_MISS_BAND` | `0.15` | Distance below the block threshold that still counts as a near miss |
| `AIGATEWAY_QUARANTINE_DIRECTORY` | | Directory for samples. Unset: memory only |
| `AIGATEWAY_MASKING_SESSIONS_ENABLED` | `false` | Keep placeholder mappings for `/v1/session/unmask` (stage mode) |
| `AIGATEWAY_MASKING_SESSIONS_TIME_TO_LIVE` | `900` | Lifetime of a mapping in seconds |
| `AIGATEWAY_MASKING_SESSIONS_EXTENDED_TIME_TO_LIVE` | `14400` | Lifetime after `/v1/session/extend` |
| `AIGATEWAY_MASKING_SESSIONS_MAX_SESSIONS` | `10000` | Mappings kept at the same time |

## Architecture

A request passes a fixed sequence of stages. Each stage works on the output of
the previous one, and a request that is blocked never reaches the upstream.
The order cannot be configured: masking has to happen before the cache key is
built, and the cache lookup has to come after the checks.

```
client --> identity --> rate limit --> size limits --> injection scan
       --> secret redaction --> PII masking --> DLP --> cache --> upstream

client <-- restore placeholders <-- cache store <-- upstream response
```

The code is a Swift package with four targets: `GatewayCore` (decision, policy
and event types), `InputFirewall` (the scanners and the PII gate),
`GatewayServer` (HTTP server, provider adapters, pipeline, cache) and the
`aigatewayd` executable. The first two can be used as a library without the
server. Design rules and their reasons are in
[docs/architecture.md](docs/architecture.md), the rule IDs that appear in logs
in [docs/rules.md](docs/rules.md).

## API

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/chat/completions` | Chat request in the OpenAI format |
| POST | `/v1/messages` | Chat request in the Anthropic format |
| POST | `/api/chat` | Chat request in the Ollama format |
| GET | `/healthz` | Liveness check |

Request fields, status codes, identity headers, stage mode and the log format
are described in [docs/api.md](docs/api.md).

## Contributing

Bug reports and pull requests are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the build, the tests and the rules a
change has to follow. Please report security issues privately as described in
[SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
