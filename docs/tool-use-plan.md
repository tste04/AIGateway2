# Tool use — implementation plan

Status: **planned**, not built. Today every adapter rejects a request that
carries `tools` or `tool_choice` — refuse, don't drop. This document is the
plan for lifting that restriction, written before the first line of code so
that the security decisions are made deliberately rather than emerging from
the implementation.

**Primary target: Claude Code** against the Anthropic Messages dialect.
**Reusability is a design requirement, not an afterthought:** everything
except the wire format lives in one canonical model and one set of firewall
rules, so the OpenAI and Ollama dialects reuse the whole middle and add only
their encoders and decoders. If a decision ever forces a choice between a
clean canonical model and a Claude Code shortcut, the canonical model wins —
that is what makes the second dialect cheap.

## Why this is worth the effort

An agent loop is the gateway's core use case: agents read files, logs and
mail through tools, and everything they read comes back through the gateway
as a tool result on the next request. Tool results are therefore exactly the
place where

- an injected instruction enters the conversation (the attack path the trust
  model already names: `tool` → untrusted),
- credentials from a log file leak toward the provider,
- personal data from a mailbox leaks toward the provider.

Today the gateway refuses such requests outright, which is safe but pushes
agent traffic around the gateway instead of through it.

## What exists and is reused unchanged

| Piece | Reused for |
|---|---|
| `ChatMessage.Role.tool` → untrusted trust weight | scanning tool results |
| Secret redaction (one way, `[SECRET]`) | credentials inside tool results |
| PII masking with deterministic per-partition placeholders | personal data inside tool results, stable across loop iterations |
| `MaskingSessionStore` (the bracket across the agent loop) | one mapping for the whole tool loop |
| `StreamRewriter` (prefix-holdback unmasking) | text deltas; extended for buffered tool blocks |
| "Refuse, don't drop" field policy | everything that stays unsupported |

## Design decisions (to be recorded in architecture.md when built)

1. **The gateway never executes a tool.** It inspects and rewrites traffic.
   Tool execution stays on the client (Claude Code) side, output-side checks
   stay in OutputGuardrails.
2. **Canonical model, three dialects.** `ToolDefinition` (name, description,
   raw JSON schema), `ToolCall` (id, name, arguments as JSON text) on
   assistant messages, and tool results as `role: tool` messages carrying the
   call id. Anthropic's `tool_use`/`tool_result` blocks, OpenAI's
   `tool_calls`/`role:"tool"` and Ollama's variant all map onto this without
   loss; each adapter owns only the mapping.
3. **Tool results get the full firewall.** Injection scan at untrusted
   weight, secret redaction, PII masking, DLP — the same stages as user
   text, same order (secrets before PII before DLP, before the cache key).
4. **Tool definitions are scanned, never rewritten.** A definition is code
   shipped by the client, but with MCP servers in play its description text
   is third-party content — a known injection channel. Definitions are
   scanned (findings can block), but masking or redacting inside a JSON
   schema would silently break the tool: refuse, don't drop. Definitions
   count toward `maxInputBytes`.
5. **Tool call arguments are unmasked on the way out.** The client executes
   the tool and needs real values where the model wrote placeholders. The
   client side is the trusted side of the bracket — this is the same rule as
   unmasking the response text, applied to `arguments`.
6. **Requests with tools are never cached.** A tool call is a side effect to
   be; replaying one from a cache would be wrong even when the text matches.
   `CacheEligibility` excludes them (new rule + test).
7. **Streaming buffers tool blocks, not the response.** Text deltas stream
   through the `StreamRewriter` as today. A `tool_use` block arrives as
   partial JSON (`input_json_delta`) that cannot be scanned or unmasked
   mid-stream; the block is buffered until complete, rewritten, then
   emitted. Never buffer the whole response.
8. **Feature flag, default off at first.** A `tools` config section with
   `enabled: false` ships first; the current refusal stays the default until
   the phases below are green. Flipping the default is the last commit, not
   the first.
9. **Rule IDs are add-only**, as always. New findings (e.g. a blocked
   definition) get new IDs; nothing is renamed.

## Settled: `cache_control` and `metadata`

Claude Code sends both. Neither changes the meaning of a request, so the
strict reading of "refuse, don't drop" does not apply; the question is cost.

- **`metadata`: pass through verbatim.** It is attribution, not content.
- **`cache_control`: preserve, in phase 5 — not deferred to v2.** Claude
  Code lives on prompt caching: an agent session resends its whole growing
  history every turn, and cached input tokens cost a fraction of the base
  price. A gateway that drops the cache markers multiplies the operator's
  API bill on long sessions, which is an adoption killer for the primary
  target. The cost of preserving it is contained: an opaque per-message
  annotation field in the canonical model that adapters carry through
  untouched.

  The masking design makes this work rather than fighting it: placeholders
  are deterministic per partition, so the masked history is stable across
  turns and cached prefixes keep hitting *through* the gateway. Prompt
  caching survives the firewall — that belongs in the README once built,
  because it is a property competing designs (random placeholders) do not
  have.

## Phases

Each phase lands as a series of small commits, each pushed and CI-verified
on both platforms before the next. A phase that touches behavior starts with
characterization tests of the behavior it changes.

**Phase 0 — pin the present.** Tests that today's rejection of
`tools`/`tool_choice` is exact per dialect, so the later lift is a visible,
deliberate diff. Conformance vectors for the three attack cases this feature
exists for: injection in a tool result, credential in a tool result, PII in
a tool result.

**Phase 1 — canonical model.** `ToolDefinition`, `ToolCall`, the new fields
on `ChatRequest`/`ChatMessage`; `scannableText` covers result content;
definitions count toward the size guard; cache ineligibility. No adapter
changes yet — the model is testable without wire formats.

**Phase 2 — firewall semantics.** The per-part rules from decisions 3–5:
results through all stages, definitions scanned-never-rewritten, arguments
unmasked outbound. Tests per rule, including the three vector cases
end-to-end through `GatewayPipeline`.

**Phase 3 — Anthropic dialect, non-streaming.** Block mapping both ways
(`tool_use`, `tool_result`, mixed text+tool messages), argument unmasking in
`encodeResponse`, round-trip tests, and an end-to-end test with a Claude
Code-shaped request against the fake downstream. After this phase a
non-streaming Claude Code session works through the gateway.

**Phase 4 — streaming.** Per-block buffering of `input_json_delta`,
emission of rewritten complete blocks, `StreamRewriter` unchanged for text.
Tests: a placeholder split across chunks inside `arguments`, interleaved
text and tool blocks, a stream error mid-block.

**Phase 5 — Claude Code compatibility.** Captured real traces as fixtures;
implement the settled `cache_control`/`metadata` handling (preserve both,
see above); system-prompt-as-blocks;
document the exact subset of the Messages API the gateway understands in
`docs/api.md`. Acceptance test: Claude Code pointed at the gateway via
`ANTHROPIC_BASE_URL` completes a session that reads a file containing a
seeded credential and a seeded name — the upstream sees `[SECRET]` and a
placeholder, the local session sees real values.

**Phase 6 — OpenAI dialect.** Mapping only: `tool_calls` with JSON-string
arguments, `role:"tool"` with `tool_call_id`, streamed `delta.tool_calls`
accumulation per index. Everything from phases 1–2 and 4 is reused as is —
this phase is the test of the reusability requirement, and its size is the
measure: if it needs more than mapping plus tests, phase 1 got the model
wrong.

**Phase 7 — Ollama dialect, docs, default.** Ollama's tool variant; update
`architecture.md` (pipeline section and the decisions above, with date),
`rules.md` (new IDs), README and CHANGELOG; flip `tools.enabled` to the
agreed default as the final, separate commit.

## Deliberate limits (v1)

- Tool **result content is treated as text** for masking and redaction.
  JSON-aware masking (string values only, never keys) is a later hardening;
  until then a structured result is masked like prose, which can over-mask
  but never under-masks.
- No schema validation of arguments against the definition — that is the
  client's and provider's contract; the gateway checks content, not types.
- `tool_choice` passes through once tools are enabled; the gateway does not
  second-guess which tool the client forces.
- Images and other binary blocks stay rejected; this plan adds tool blocks,
  nothing else.

## Acceptance

- CI green on Linux and macOS after every push, as always.
- The three conformance vectors from phase 0 pass end-to-end.
- The phase 5 acceptance test passes against a captured Claude Code trace.
- Phase 6 lands as mapping + tests only.
