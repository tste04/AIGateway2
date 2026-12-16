# Configuration

`aigatewayd` runs without any configuration: it listens on `127.0.0.1:8080`
and forwards to an Ollama instance on `127.0.0.1:11434`. Everything else is
set through environment variables, a JSON file, or both.

## Sources and precedence

1. Built-in defaults.
2. A JSON file, given with `--config <path>` or `AIGATEWAY_CONFIG`.
3. Environment variables. They override the file.

Credentials are read from the environment only. The file has no keys for
them, so a file can be committed or attached to a bug report.

## Environment variables

Every setting in the JSON file has an environment variable named
`AIGATEWAY_<SECTION>_<KEY>` in upper snake case:

| JSON | Environment variable |
|---|---|
| `server.port` | `AIGATEWAY_SERVER_PORT` |
| `server.upstreamBaseURL` | `AIGATEWAY_SERVER_UPSTREAM_BASE_URL` |
| `rateLimit.requestsPerInterval` | `AIGATEWAY_RATE_LIMIT_REQUESTS_PER_INTERVAL` |
| `nextStage` (top level) | `AIGATEWAY_NEXT_STAGE` |

The complete list with defaults is in the [README](../README.md#configuration)
and in [`.env.example`](../.env.example).

- Booleans accept `true`, `false`, `1`, `0`, `yes`, `no`, `on` and `off`.
- An empty value counts as not set.
- The daemon does not read `.env` files itself. Docker Compose does. For a
  local build, export the file first: `set -a; . ./.env; set +a`.

## JSON file

The file is one JSON object with optional sections.
[`aigatewayd.example.json`](aigatewayd.example.json) contains every key except
`nextStage`, with the default values. Two of its values are examples, because
the defaults are unset: `embedder.baseURL` and `quarantine.directory`. Remove
them unless you want an embedding service or samples on disk. A stage mode
example is in [`aigatewayd.stage.example.json`](aigatewayd.stage.example.json).

```json
{
  "server": { "port": 8080, "upstream": "openai", "upstreamBaseURL": "https://api.openai.com" },
  "stages": { "secrets": true, "pii": true, "dlp": false },
  "rateLimit": { "enabled": true, "requestsPerInterval": 120 }
}
```

Sections: `server`, `policy`, `stages`, `cache`, `embedder`, `rateLimit`,
`identity`, `quarantine`, `maskingSessions`, plus the top-level keys
`nextStage` and `drainSeconds`.

## Validation

The daemon refuses to start, with a `startup-failed` log line, if

- the file contains an unknown key,
- a value in the file has the wrong type (for example `"port": "8080"`), also
  when an environment variable overrides it, or an environment variable
  cannot be parsed,
- `server.port` is outside 1 to 65535 or `server.upstream` is not `openai`,
  `anthropic` or `ollama`,
- `identity.enabled` is true and `AIGATEWAY_IDENTITY_SECRET` is not set,
- `cache.enabled` is true with `server.loopbackOnly` false and
  `identity.enabled` false. All callers would share one cache partition and
  could receive each other's answers.

## Common setups

OpenAI as upstream:

```bash
export AIGATEWAY_SERVER_UPSTREAM=openai
export AIGATEWAY_SERVER_UPSTREAM_BASE_URL=https://api.openai.com
export AIGATEWAY_UPSTREAM_API_KEY=...
```

Anthropic as upstream:

```bash
export AIGATEWAY_SERVER_UPSTREAM=anthropic
export AIGATEWAY_SERVER_UPSTREAM_BASE_URL=https://api.anthropic.com
export AIGATEWAY_UPSTREAM_API_KEY=...
```

Any service that implements the OpenAI chat completions API works with
`AIGATEWAY_SERVER_UPSTREAM=openai` and its base URL. The gateway appends
`/v1/chat/completions`, `/v1/messages` or `/api/chat` depending on the
upstream dialect.

Response cache with semantic hits through a local Ollama embedding model:

```bash
export AIGATEWAY_CACHE_ENABLED=true
export AIGATEWAY_EMBEDDER_BASE_URL=http://127.0.0.1:11434
export AIGATEWAY_EMBEDDER_MODEL=nomic-embed-text
```

Without `AIGATEWAY_EMBEDDER_BASE_URL` the cache serves exact repeats only.

Separate callers by tenant (cache partition) and subject (rate limit):

```bash
export AIGATEWAY_IDENTITY_ENABLED=true
export AIGATEWAY_IDENTITY_SECRET=...   # also sent by the proxy as x-gateway-auth
export AIGATEWAY_RATE_LIMIT_ENABLED=true
```

## Deployment notes

- The gateway speaks plain HTTP and does not authenticate users. In the
  default configuration anyone who can reach the port can use the upstream
  API key. Keep the default loopback bind, or put a reverse proxy with TLS and
  authentication in front. With `identity.enabled` true and
  `identity.allowAnonymous` false, requests without the shared secret are
  answered with 401, which limits access to that proxy.
- Inside a container the bind must be non-loopback
  (`AIGATEWAY_SERVER_LOOPBACK_ONLY=false`, preset in the Docker image). Publish
  the port on the host's loopback interface: `-p 127.0.0.1:8080:8080`.
- Logs go to standard error as JSON lines and contain no prompt text. See
  [api.md](api.md#log-output).
- The quarantine is the only feature that writes request content to disk.
  With `quarantine.detail` set to `masked` or `raw` and a
  `quarantine.directory`, samples are stored unencrypted. Protect that
  directory. Expired samples are deleted when the next sample is stored and
  at shutdown.
- PII placeholders, cache entries and masking sessions live in memory and are
  lost on restart.
- SIGTERM and SIGINT stop the daemon gracefully. Exit status 1 means that
  requests were still running after `drainSeconds`.
