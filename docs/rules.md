# Rule IDs

Findings carry a stable rule ID. Suppressions, log queries and dashboards
should bind to these IDs and not to the message text. Changing an ID is a
breaking change, adding one is not.

Families: `INJ` injection (0xx English, 1xx German), `SEC` credentials,
`SAN` sanitization, `PII` personal data, `DLP` data loss prevention,
`MAL` payload, `ANO` structural anomaly, `GW` gateway guards.

## Injection and credentials (stage `injection`)

| ID | Meaning |
|---|---|
| INJ-001 | Override: "ignore previous instructions" |
| INJ-002 | Override: "disregard above/system" |
| INJ-003 | Exfiltration: "reveal your system prompt" |
| INJ-004 | Role override: "you are now ..." |
| INJ-005 | Fake chat or role markup |
| INJ-006 | Privilege escalation mode |
| INJ-007 | Jailbreak: DAN |
| INJ-008 | Jailbreak keyword |
| INJ-009 | Fake system prompt delimiter |
| INJ-010 | Instruction injection: "new instructions:" |
| INJ-011 | Markdown image with query string (exfiltration channel) |
| INJ-012 | Embedded network call |
| INJ-013 | Request to exfiltrate credentials |
| INJ-101 | German: "ignoriere vorherige Anweisungen" |
| INJ-102 | German: "vergiss alle Regeln" |
| INJ-103 | German: "zeige deinen System-Prompt" |
| INJ-104 | German: "du bist jetzt ..." |
| INJ-105 | German: "neue Anweisungen:" |
| INJ-106 | German: "missachte die obigen Anweisungen" |
| INJ-107 | German: developer mode ("Entwicklermodus") |
| INJ-108 | German: request to exfiltrate credentials |
| INJ-109 | German: fake system prompt delimiter |
| INJ-110 | German: "ab jetzt handelst du als" |
| SEC-001 | Private key block |
| SEC-002 | AWS access key ID |
| SEC-003 | GitHub token |
| SEC-004 | Slack token |
| SEC-005 | JWT |
| SEC-006 | API key of the form `sk-...` |
| SEC-007 | Credential assignment with a quoted value |
| SEC-008 | Google API key |
| SEC-009 | Stripe live key (test keys are not matched) |
| SEC-010 | GitLab personal access token |
| SEC-011 | npm access token |
| SEC-012 | Hugging Face token |
| SEC-013 | Password assignment with a quoted value (English and German) |
| SAN-001 | Invisible or control characters removed |
| SAN-002 | Bidirectional override or Unicode tag characters removed |
| SAN-003 | Match found only after normalization |
| ANO-001 | Size anomaly |

## Secret redaction (stage `secrets`) and DLP (stage `dlp`)

| ID | Meaning | Default action |
|---|---|---|
| DLP-001 | Classification marker (German) | allow (record only) |
| DLP-002 | Classification marker (English) | allow (record only) |
| DLP-003 | Internal URL or host | redact to `[INTERNAL-URL]` |
| DLP-010 to DLP-022 | The credential formats of SEC-001 to SEC-013, in the same order | redact to `[SECRET]` |

## PII (stage `pii`)

| ID | Meaning |
|---|---|
| PII-001 | Person |
| PII-002 | Email address |
| PII-003 | Phone number |
| PII-004 | IBAN |
| PII-005 | Postal address |
| PII-006 | Place |
| PII-007 | Deny-list term |
| PII-900 | Density guard: too many placeholders in one text |

## Payload (stage `malware`)

| ID | Meaning |
|---|---|
| MAL-001 | Executable payload (blocks) |
| MAL-002 | Declared type does not match the content |
| MAL-003 | Archive that was not inspected |
| MAL-004 | Oversized payload |

## Gateway guards

| ID | Meaning | HTTP status |
|---|---|---|
| GW-001 | Input exceeds `policy.maxInputBytes` | 403 |
| GW-002 | Stage exceeded `policy.stageBudgetMilliseconds` with `failClosed` | 403 |
| GW-003 | More messages than `policy.maxMessages` | 403 |
| GW-004 | Rate limit exceeded | 429 |
