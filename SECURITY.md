# Security Policy

AI Gateway is a security component: an input firewall in front of a language
model. Vulnerability reports are handled with priority.

## Reporting a vulnerability

Please do not open a public issue for security-relevant findings.

- Preferred: report privately through GitHub under
  [Security > Report a vulnerability](https://github.com/tste04/AIGateway2/security/advisories/new).
- Alternatively by email: hello@tstellmacher.com

Include the affected component (scanner, pipeline stage, HTTP server, daemon),
a minimal reproduction and the impact you see. A request body that
demonstrates the problem is more useful than a long description.

You can expect an acknowledgement within a few days. Please allow a reasonable
time for a fix before public disclosure. Reporters are credited unless they
prefer otherwise.

## Scope

In scope, roughly in order of severity:

- Bypass of a detection stage by construction: encoding tricks, normalization
  gaps or parser differentials that defeat injection, secret, PII, DLP or
  payload detection. A phrasing the rule set does not know yet is not a
  bypass in this sense.
- Payload leaving the gateway where it must not: cleartext PII or credentials
  in audit events, logs, the cache, or the quarantine beyond the configured
  detail level.
- Cross-tenant effects: cache answers or masking sessions reaching a principal
  they do not belong to.
- Transport weaknesses in `HTTPServer` or `UpstreamClient`, such as request
  smuggling or resource exhaustion beyond the documented limits.

Out of scope:

- Findings that require ignoring the documented deployment model (loopback
  bind, or a reverse proxy with TLS and authentication in front).
- Missing patterns for new attack phrasings. Please open a regular issue.
- Denial of service by volume against an instance without the rate limit
  enabled.

## Supported versions

Fixes land on the `main` branch. There are no maintained release branches.
