# HTTP API

The gateway accepts chat requests in three dialects and forwards them to the
configured upstream. The dialect is chosen by the request path and is
independent of the upstream dialect: a client can send an OpenAI request while
the gateway talks to Anthropic or Ollama.

| Method | Path | Purpose |
|---|---|---|
| POST | `/v1/chat/completions` | Chat request, OpenAI dialect |
| POST | `/v1/messages` | Chat request, Anthropic dialect |
| POST | `/api/chat` | Chat request, Ollama dialect |
| POST | `/v1/session/unmask` | Restore placeholders (stage mode) |
| POST | `/v1/session/extend` | Extend a masking session (stage mode) |
| POST | `/v1/session/close` | Discard a masking session (stage mode) |
| GET | `/healthz` | Liveness check, returns `{"status":"ok"}` |

Responses carry an `X-Correlation-ID` header. The same ID appears in the
`audit` and `completion` log lines of the request. The exception are requests
that the HTTP layer rejects before they are processed: malformed HTTP (400),
413 and 503.

The server handles one request per connection (`Connection: close`). The body
is read as announced by `Content-Length`. Requests with a `Transfer-Encoding`
header (chunked bodies) are rejected with 400.

## Chat requests

Request and response bodies follow the format of the respective provider.
The finish reason is passed on as the upstream reported it, so a client can
see the value of another dialect (`stop` from an OpenAI or Ollama upstream,
`end_turn` from Anthropic). The gateway reads these fields:

| Field | Notes |
|---|---|
| `model` | Required. Passed to the upstream unchanged. |
| `messages` | Required. Of each message the role and the text are used. Roles: `system`, `user`, `assistant`, `tool`. Any other role is treated and forwarded as `user`. |
| `system` | Anthropic dialect: top-level system prompt. |
| `stream` | `true` streams the response. |
| `temperature` | Forwarded. |
| `max_tokens` | Forwarded. Ollama dialect: `options.num_predict`. |

Other fields are not forwarded. Fields that would change the meaning of the
request if dropped are rejected with 400:

| Dialect | Rejected fields |
|---|---|
| OpenAI | `tools`, `tool_choice`, `functions`, `function_call`, `response_format` |
| Anthropic | `tools`, `tool_choice` |
| Ollama | `tools`, `format`, and `images` in a message |

In all dialects, message content with image, audio, file or other binary
blocks is rejected as well.

Tool calling is not supported, and what belongs to it inside a message is
dropped without an error: `tool_calls` and `tool_call_id` in the OpenAI
dialect, `tool_use` and `tool_result` content blocks in the Anthropic dialect.
A `tool` message with plain text is scanned and forwarded with its role and
text only.

Client `Authorization` and `x-api-key` headers are not forwarded. The gateway
authenticates to the upstream with `AIGATEWAY_UPSTREAM_API_KEY`.

Example:

```bash
curl http://127.0.0.1:8080/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"llama3.2","messages":[{"role":"user","content":"Hello"}]}'
```

### Streaming

With `"stream": true` the response is sent as server-sent events (OpenAI and
Anthropic dialects) or newline-delimited JSON (Ollama dialect). Placeholders
are restored across chunk boundaries.

- OpenAI dialect: `chat.completion.chunk` events, then `data: [DONE]`.
- Anthropic dialect: `content_block_delta` events, then `message_stop`. The
  stream contains `data:` lines only, without `event:` lines and without a
  `message_start` event.
- Ollama dialect: one JSON object per line, the last one with `"done": true`.

A streamed response always starts with status 200, because the stream is
opened before the upstream is contacted. If the upstream fails, the gateway
sends one error event in the client's dialect and closes the connection. In
the OpenAI and Anthropic dialects no terminating event follows. In the Ollama
dialect the error object itself carries `"done": true`. The `completion` log
line of such a request reports status 502.

## Status codes

| Status | Body | Cause |
|---|---|---|
| 200 | provider format | Request forwarded or served from the cache |
| 400 | `{"error": "..."}` | Malformed HTTP request, invalid JSON, missing `model` or `messages`, unsupported field |
| 401 | `{"error": "unauthenticated"}` | Identity headers without a valid `x-gateway-auth`, or no valid `x-gateway-auth` while `identity.allowAnonymous` is false |
| 403 | `{"error": "blocked by input firewall", "correlation_id": "..."}` | A firewall stage blocked the request |
| 404 | `{"error": "unknown route ..."}` | Unknown path or method |
| 413 | `{"error": "payload too large"}` | Body larger than `server.maxBodyBytes` |
| 429 | `{"error": "rate limit exceeded", "correlation_id": "..."}` | Rate limit, with a `Retry-After` header in seconds |
| 502 | `{"error": "upstream failure", "correlation_id": "..."}` | The upstream failed or timed out (requests without `stream` only) |
| 503 | `{"error": "server overloaded"}` | More than `server.maxConcurrentConnections` connections |

With `server.debugErrorDetails` enabled, 403 responses add `rules` (the rule
IDs that fired), 401 and 502 responses add `detail`. Without it, look up the
correlation ID in the audit log.

## Identity headers

Used only when `identity.enabled` is true. They are meant to be set by a
component in front of the gateway that has authenticated the user.

| Header | Meaning |
|---|---|
| `x-gateway-auth` | Shared secret (`AIGATEWAY_IDENTITY_SECRET`) |
| `x-gateway-subject` | Caller ID. Together with the tenant, the key for the rate limit. |
| `x-gateway-tenant` | Tenant. Part of the cache partition. |
| `x-gateway-scopes` | Comma-separated scopes. Part of the cache partition. |

The cache partition separates cache entries, PII placeholders and masking
sessions. A request with a valid secret and none of the other three headers
is processed as `anonymous`. With identity disabled, these headers are
ignored and every caller is `anonymous`.

## Stage mode

When `nextStage` is set, the gateway posts the checked request to that URL
instead of calling a provider.

Request sent to the next stage:

```json
{
  "correlation_id": "6F9A...",
  "principal": {"subject": "alice", "tenant": "acme", "scopes": ["read"]},
  "verdict": {
    "disposition": "allowModified",
    "risk_score": 0.0,
    "findings": [
      {"rule": "PII-001", "category": "pii", "severity": "high", "weight": 0, "occurrences": 1}
    ]
  },
  "request": {
    "model": "llama3.2",
    "stream": false,
    "messages": [{"role": "user", "content": "Write to [Person-1]"}]
  }
}
```

Expected response: `{"content": "...", "model": "...", "finish_reason": "...",
"usage": {"prompt_tokens": 1, "completion_tokens": 1}}`. Only `content` is
required. For streaming, the next stage answers with newline-delimited JSON
objects carrying `delta` (text), optionally `usage`, or `error` (message).

### Session endpoints

With `maskingSessions.enabled`, the placeholder mapping of a request stays
available after the response, so that a later step can restore the original
values. All three endpoints take a JSON body with the `correlation_id` of the
original request. Access is limited to callers in the same cache partition.

| Path | Body | Response |
|---|---|---|
| `/v1/session/unmask` | `correlation_id`, `content`, optional `keep` (bool) | `{"content": "...", "restored": true}`. The session is closed unless `keep` is true. If the session is unknown or expired, the content is returned with placeholders and `restored` is false. |
| `/v1/session/extend` | `correlation_id` | `{"extended": true}`, or 404 with `{"extended": false}` |
| `/v1/session/close` | `correlation_id` | `{"closed": true}` |

## Log output

The daemon writes one JSON object per line to standard error.

| `event` | Fields |
|---|---|
| `started` | `port`, `loopback_only`, `target`, `stages`, `cache`, `rate_limit` |
| `audit` | `correlation_id`, `subject`, `tenant`, `model`, `disposition`, `risk_score`, `rules`, `categories`, `content_bytes`, `total_ms`, `degraded` |
| `completion` | `correlation_id`, `subject`, `model`, `status`, `streamed`, `cache_hit`, `upstream_ms`, and `prompt_tokens`, `completion_tokens` if the provider reported them |
| `signal`, `stopping`, `stopped` | Shutdown progress. `stopped` reports `drained`. |
| `startup-failed` | `error` |

Log lines never contain prompt or response text. They do contain `subject` and
`tenant`.
