# Architecture

This document describes how AI Gateway is built and why. It is the reference
for contributors: a change that contradicts a rule stated here needs a change
to this file in the same pull request, with the reason.

## Scope

AI Gateway sits between a client and one upstream: a model provider, or the
next stage of a larger system. It inspects and rewrites the request, forwards
it, and restores masked values in the response.

In scope: prompt-injection detection, secret redaction, PII masking with a
round trip, DLP rules, structural payload checks, a response cache, a rate
guard, audit and completion events.

Out of scope: routing between providers, retries and fallbacks, policy
engines, agent loops, output guardrails, TLS termination, tool calling and
multimodal content.

## Modules

| Target | Contents | Depends on |
|---|---|---|
| `GatewayCore` | Decisions, findings, rule IDs, policy, audit and completion events, principals, quarantine types | Foundation |
| `InputFirewall` | Injection scanner, text normalizer, secret patterns, DLP scanner, structural payload scanner, PII gate | `GatewayCore` |
| `GatewayServer` | HTTP server, provider adapters, pipeline, cache, rate guard, daemon configuration | both of the above |
| `aigatewayd` | Executable: reads configuration, wires the parts, handles signals | `GatewayServer`, `GatewayCore` |

`GatewayCore` and `InputFirewall` are usable without the server, for example to
scan retrieved documents in another process. A detection stage must never
depend on `GatewayServer`.

Foundation is the only dependency. Inbound HTTP is a small POSIX socket server,
outbound HTTP uses `URLSession`.

## Request pipeline

```
request
  1. identity          resolve the caller (PrincipalResolver)
  2. rate guard        token bucket per tenant and subject, answers 429
  3. size guard        maxInputBytes, maxMessages
  4. malware           structural checks on attachments
  5. injection         per message, weighted by the trust of its role
  6. secrets           redact credentials, one way
  7. PII               mask personal data, reversible
  8. DLP               block, redact or observe by rule
  9. cache lookup      exact, then semantic
 10. upstream          provider or next stage
response
 11. unmask, store in cache, emit the completion event
```

Steps 1 and 2 live in `GatewayService`, steps 3 to 9 in `GatewayPipeline`.
Configuration can switch stages on and off. It cannot reorder them, because
the order carries security properties:

- The rate guard runs before any scanning. A limit that applies after the
  scanners has already spent the CPU time it was meant to save.
- The size guard runs before every rule set. Without it the regular
  expressions run over inputs of arbitrary size.
- Malware checks run before anything parses content.
- Secret redaction runs before PII masking. Both stages rewrite text, and a
  credential that the PII stage has partly replaced no longer matches its
  pattern.
- PII masking runs before the cache key is built, so cleartext does not end up
  in the cache index. Placeholders are stable within a partition, so a
  repeated request produces the same key.
- DLP runs after PII masking. Redaction is one way, and it must not remove
  text that the masking round trip is expected to restore.
- The cache lookup runs after the firewall stages. Otherwise the cache could
  be filled with poisoned prompts or used to bypass the firewall.

Text flows through the stages: each stage works on the output of the previous
one, and what leaves the last stage is forwarded.

## Detection

### Scanners detect, the policy decides

A `ContentScanner` returns a `ScanResult`: findings, a score and the cleaned
content. It never decides to block. Thresholds and failure behavior are
operating parameters in `GatewayPolicy` and can change without touching a
detection rule.

### Stable rule IDs

Suppressions, SIEM correlation and dashboards bind to `RuleID` values such as
`INJ-001`. Changing an ID is a breaking change. Adding IDs and rewording
finding messages is fine. The registry is in [rules.md](rules.md).

### Trust follows the message role

Each message is scanned with the trust level of its role, not the prompt as a
whole.

| Role | Trust | Reason |
|---|---|---|
| `system` | trusted | written by the application |
| `user`, `assistant` | neutral | |
| `tool` | untrusted | tool output is third-party content that a model may read as an instruction |

The same string can pass in a system message and be blocked in a tool result.
A role the gateway does not know, such as `developer` or `function`, is
treated and forwarded as `user`. `SourceTrustResolver`, the library type for
callers that label their sources themselves, resolves an unknown source type
to `untrusted`.

The role label comes from the client. Unless something in front of the gateway
authenticates the application, a caller can declare an injection as `system`
to get the trusted discount. `policy.capClientSystemTrust` caps client-supplied
system messages at `neutral` for that case. It is off by default because the
discount is correct where the application is authenticated.

### Risk per message: maximum, not sum

The pipeline takes the maximum risk over all messages. Scores from messages
with different trust multipliers have no common unit, so a sum would be
meaningless. The cost: two medium findings in two messages do not add up. That
is accepted because the patterns that should block fire within one message,
and an attacker who spreads an instruction over several messages also breaks
the word sequences the rules match. Lower `blockThreshold` if cumulative
behavior is needed.

### Normalization is for detection only

Patterns also run against a normalized surface: NFKC, homoglyph folding,
separator collapsing and decoded Base64. That surface is never forwarded.
Folding homoglyphs in the payload would destroy legitimate Cyrillic or Greek
text. The rules run against that surface only if normalization changed the
text and the rule did not already match the original. A match that appears
only after normalization adds `SAN-003`, because it indicates an evasion
attempt.

### Limits and failure behavior

- `policy.maxInputBytes` and `policy.maxMessages` reject a request instead of
  raising its score. Attachments count toward the byte limit.
- `policy.stageBudgetMilliseconds` is evaluated after each stage, not as an
  interruption. The stages are regular-expression runs without I/O, and a
  backtracking run cannot be cancelled from outside in Swift. A stage that
  exceeds the budget marks the decision `degraded`; `failClosed` then blocks
  with `GW-002`, `failOpen` lets the request pass. Both are visible in the
  audit event. The effective bound on rule runtime is `maxInputBytes`.

## Secrets, PII and DLP

### Secret redaction

Credential formats (private key blocks, cloud and service tokens, quoted
password assignments) are replaced with `[SECRET]`. The injection stage scores
the same formats (`SEC-0xx`), but a single credential in a user message stays
below the block threshold, so detection alone would still send it to the
provider and into the cache index. Detection and redaction share one pattern
source (`defaultSecretPatterns`). Redaction is one way: there is no legitimate
reason to restore a credential in a response.

The scores of different formats add up within a message. Two different kinds
of credentials in one user message reach the default block threshold, and the
request is rejected instead of redacted.

### PII masking

The PII stage replaces personal data with placeholders such as `[Person-1]`
and restores them in the response.

- PII findings do not block. Personal data is handled by masking it, so the
  findings carry weight 0 and produce `allowModified`. The only exception is
  the density guard with `onDensityExceeded: abstain`.
- Trust does not weight PII. An IBAN needs the same protection in a system
  message as in a tool result.
- The pipeline masks the user's question too. `keepQueriedEntity` exists in
  the library for callers that separate question and context. In the gateway
  the question is part of the prompt, and the same name would otherwise appear
  once in cleartext and once as a placeholder.
- One vault per cache partition. Two tenants must not share a placeholder
  space, and a name learned from one must not be recognized or restored for
  the other. The response path uses the mapping of this request
  (`MaskingSession`), never a lookup in the vault.
- Within a partition the vault keeps state across requests. The same value
  gets the same token, which the cache key depends on, and a surname is linked
  to a full name seen earlier: after "Anna Schmidt", a later "Frau Schmidt"
  is restored as "Frau Anna Schmidt". Callers in one partition can therefore
  see names from each other's requests, as they can see each other's cached
  answers.
- The vaults stay in memory until the process exits. A vault on disk would be
  a file with the personal data the stage keeps away from the provider.
- Unmasking works on streams. A placeholder can be split across chunks, so
  `StreamRewriter` holds back exactly the text that could be the start of a
  known placeholder. Ordinary text is not delayed.

The patterns target German text (salutations, street and postal code formats,
a first-name lexicon). Other languages need their own patterns.

### DLP

A DLP rule has an action: `block`, `redact` or `allow`. `allow` records a
finding without changing anything, which is how a rule is observed before it
is enforced. The built-in catalog is small because real DLP rules are specific
to an organization:

- Classification markers (`DLP-001`, `DLP-002`) are observed only. The marker
  is not the secret, the document is. Removing the word would hide the warning
  and leave the content unchanged.
- Internal URLs (`DLP-003`) are redacted, because the host name itself is the
  leak.

Rule of thumb: redact when the match is the damage. When the match only
indicates damage, record it.

### Payload scanning

`PayloadScanner` is an interface, not a malware engine. It works on bytes so
that an attachment is checked before it is decoded. `StructuralPayloadScanner`
is the built-in implementation: executable formats (`MAL-001`), declared type
versus content (`MAL-002`), unscanned archives (`MAL-003`) and size
(`MAL-004`). The declared media type is attacker-controlled and is only
compared against the content. The file name is not used.

The HTTP adapters do not fill `ChatRequest.attachments`. Requests with binary
content blocks are rejected instead of being forwarded without a check. The
stage is reachable through the library API.

## Semantic cache

- Partitioned by tenant and scopes (`Principal.cachePartition`), not by
  subject. A key per user would be safe and useless. A key on the prompt alone
  would bypass access control. Callers with equal permissions share hits.
- Exact match first. The semantic stage is a second step with a high
  similarity threshold and needs an embedding service.
- Entity guard. "Revenue Q3" and "revenue Q4" are close in embedding space and
  need different answers. If numbers, dates, placeholders or capitalized words
  differ, there is no hit regardless of similarity. A missed hit costs one
  model call, a wrong hit returns a wrong answer.
- The key carries the full canonical text, not a hash. A collision would
  return the answer to someone else's question. Roles are separated by control
  characters so that different message layouts cannot produce the same key.
- The masked response is stored. A later caller resolves placeholders with
  their own mapping. Storing the unmasked response would leak personal data
  between users of a partition. An unknown placeholder is left standing.
- Not cacheable: requests with tool messages, a temperature above
  `cache.maxTemperature`, and time-dependent questions ("today", "latest").
  A missing temperature counts as cacheable.
- The cache never blocks a request. It is exempt from the stage budget and
  does not mark a decision `degraded`. A failing embedder costs only the
  semantic stage.
- Circuit breaker. After three consecutive embedder failures the semantic
  stage is skipped for 30 seconds, then calls resume and the count starts
  again. Without it every cacheable request would wait for the embedder
  timeout.
- Eviction applies the per-partition limit first, then the global limit, so
  one partition cannot push out the entries of others.
- `CacheStatistics` counts hits and misses without payload. Entries can be
  invalidated by partition and by model.
- No persistence. `snapshot()` and `restore(_:)` exist as an interface. A host
  program that writes a snapshot to disk decides on location, encryption and
  retention.
- The semantic search is a linear scan over the partition. That is adequate
  for about a thousand entries.

A daemon configuration with the cache enabled, a non-loopback bind and no
identity is rejected at startup, because all callers would share one
partition.

## Identity and rate limiting

`Principal` carries subject, tenant and scopes. Since the cache partition is
derived from it, identity is an access boundary and is resolved through
`PrincipalResolver`:

- `AnonymousPrincipalResolver` (default) ignores identity headers. There is one
  partition and no caller can select another.
- `SharedSecretPrincipalResolver` accepts `x-gateway-subject`,
  `x-gateway-tenant` and `x-gateway-scopes` only together with the shared
  secret in `x-gateway-auth` (constant-time comparison). It verifies that the
  claim comes from the component in front of the gateway that authenticated
  the user.
- A claim without a valid secret is answered with 401. A silent fallback to
  anonymous would put the caller into a different partition without notice.

Signed tokens are not verified here. The project contains no cryptographic
code, and a resolver for signed tokens belongs in a host program with a
cryptography library.

The rate guard is a token bucket keyed by tenant and subject. A cache partition is shared
on purpose, a quota must not be. Rejections are 429 with `Retry-After`. The
number of tracked subjects is capped, and only full buckets are evicted: a
partly drained bucket is the memory of the throttle, and evicting it would let
a caller reset their own limit by creating many subjects. If nothing can be
evicted, the request is rejected.

## Upstream

`Downstream` abstracts where a request goes.

- Provider mode (default): the request is encoded in the dialect of the
  configured provider (`openai`, `anthropic`, `ollama`). The client dialect is
  chosen by the request path and may differ from the upstream dialect.
- Stage mode (`nextStage`): the masked request is posted to another service
  together with the verdict (findings without message text, risk, principal).
  The raw text is never sent.

In stage mode the response may arrive long after the request, for example
after a human approval. `MaskingSessionStore` keeps the mapping in memory until
it is fetched or expires:

- It is never written to disk.
- A missing session returns the text with placeholders and `restored: false`.
  It is not resolved from the vault.
- Access is bound to the cache partition, not only to the correlation ID.
- Two lifetimes: a short default and an explicit extension through
  `/v1/session/extend`.

The canonical request model carries chat text. Fields whose removal would
change the meaning of a request are rejected with 400 instead of being
dropped: `tools`, `tool_choice`, `functions`, `function_call` and
`response_format` in the OpenAI dialect, `tools` and `tool_choice` in the
Anthropic dialect, `tools` and `format` in the Ollama dialect.

## Events and quarantine

`AuditEvent` is emitted right after the decision and before the upstream
call, so the decision is on record even if the process dies during the model
call. It never contains the prompt, the response or match excerpts: only rule
IDs, categories, sizes and timings.

`CompletionEvent` is emitted on the response path and linked by correlation
ID: model, token usage, upstream latency, cache hit. Token counts are never
estimated. If the provider reports none, the field is empty.

Because the audit trail carries no payload, tuning data needs a separate path.
`QuarantineSink` is off by default and has three levels:

| Level | Stored | Use |
|---|---|---|
| `counts` | rule IDs, categories, risk score, caller and model, no text | default when enabled |
| `masked` | PII-masked text | tuning injection rules |
| `raw` | original text | only by explicit operator decision |

It collects blocked requests and near misses within `quarantine.nearMissBand`
below the threshold. If `masked` is requested and no PII stage is configured,
the entry falls back to `counts`. `MemoryQuarantineSink` is the default,
`FileQuarantineSink` is used when `quarantine.directory` is set. Both remove
expired samples when the next sample is stored, and the daemon sweeps the
file sink once more at shutdown. There is no timer, so on an idle instance an
expired file stays on disk until then. Access control and encryption of that
directory are up to the operator.

## HTTP server

- No TLS. The server binds to loopback by default, and termination belongs to
  a reverse proxy. A hand-written TLS stack would be the largest risk in the
  project.
- One request per connection, no keep-alive, no chunked request bodies.
  Throughput is bounded by the model, not by the socket.
- One thread per connection, bounded by `maxConcurrentConnections` (503 above
  the limit), `readTimeoutSeconds`, a 64 KiB header limit and `maxBodyBytes`
  (413 based on the announced `Content-Length`).
- The reverse proxy is part of the security model: per-client rate limiting,
  authentication and protection against connection floods are expected there.
- An upstream failure after the stream has started is sent as an error event
  in the client's dialect, followed by connection close and no terminator. A
  silent end would look like a complete answer.
- Error responses contain no rule IDs (403) and no upstream detail (502) by
  default. Both can be correlated through the correlation ID.
  `server.debugErrorDetails` enables the detailed form for development.

## Configuration and daemon

`aigatewayd` only reads the configuration, wires the parts and handles
signals. Parsing lives in `GatewayServer` (`DaemonConfiguration`) and is tested
without starting a process.

- Credentials come from the environment only. Configuration files end up in
  version control, backups and bug reports, so there is no key for them.
- Unknown keys and values of the wrong type are startup errors. A misspelled
  setting that is ignored leaves the operator running with a value they
  believe they changed.
- Graceful shutdown: on SIGTERM or SIGINT the listener closes and running
  requests get `drainSeconds` to finish. If the deadline passes first, the
  daemon reports `drained: false` and exits with status 1.

## Known limitations

- Injection rules cover English (`INJ-0xx`) and German (`INJ-1xx`). Paraphrased
  attacks are not detected by regular expressions.
- PII detection is heuristic and tuned for German text. It reduces the
  personal data sent to a provider and does not guarantee completeness.
- PII and DLP rule sets are fixed in the daemon. Custom rules need a host
  program that uses the library.
- Placeholders are shared within a cache partition (see PII masking). Without
  identity that is every caller.
- PII vaults grow with the number of distinct values and partitions and are
  only cleared by a restart.
- Message roles other than `system`, `user`, `assistant` and `tool` are
  treated and forwarded as `user`.
- Tool calling is not supported. Requests with tool definitions are rejected,
  and tool calls inside messages are dropped (see [api.md](api.md)).
- Streaming responses in the Anthropic dialect contain `data:` lines without
  `event:` lines and without a `message_start` event.
- Only `model`, `messages`, `stream`, `temperature` and `max_tokens` are
  forwarded. Other sampling parameters are dropped.
- The server binds IPv4 only, either to loopback or to all interfaces.
