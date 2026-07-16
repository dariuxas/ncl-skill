# HTTP and raw HTTP templates

## Contents

- [Choose model or raw](#choose-model-or-raw)
- [Model requests](#model-requests)
- [Raw requests](#raw-requests)
- [Paths, redirects, and cookies](#paths-redirects-and-cookies)
- [Sequential requests and state](#sequential-requests-and-state)
- [Numbered response conditions](#numbered-response-conditions)
- [Request annotations](#request-annotations)
- [Authentication](#authentication)
- [Pooling and pipelining](#pooling-and-pipelining)
- [HTTP response fields](#http-response-fields)
- [Design checklist](#design-checklist)

## Choose model or raw

Use one representation per HTTP request object:

- Model request: `method`, `path`, `headers`, and optional `body`.
- Raw request: one or more strings under `raw`.

Do not mix `path` and `raw`; current engine behavior is ambiguous because model paths take precedence. Use top-level `http`, never deprecated `requests`, and never include both aliases.

Use model requests for ordinary RFC-compliant traffic. Use raw requests for exact request lines, ordered multi-request chains, unusual headers, and helpers inside wire text. `raw` alone still uses normal client behavior; add `unsafe: true` only when non-RFC bytes must survive normalization.

## Model requests

```yaml
http:
  - method: POST
    path:
      - "{{RootURL}}/api/session"
    headers:
      Content-Type: application/json
      Accept: application/json
    body: |
      {"username":"change-me","password":"change-me"}

    matchers-condition: and
    matchers:
      - type: status
        status: [401]
      - type: word
        part: header
        words:
          - "application/json"
```

A `path` list sends every listed path. Set `Content-Type` explicitly. Use `RootURL` for origin-root endpoints when input might already contain a path; `BaseURL` preserves and appends to the full supplied URL.

Current method enum: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `CONNECT`, `OPTIONS`, `TRACE`, `PATCH`, `PURGE`, `DEBUG`.

### Headers and body

`headers` is a scalar map. String values are clearest even when schema permits other scalars. `body` is a string and may contain variables/helpers. Do not embed live credentials in the template.

### Multiple paths

```yaml
http:
  - method: GET
    path:
      - "{{RootURL}}/version"
      - "{{RootURL}}/api/version"
    stop-at-first-match: true
```

This is alternative-path probing, not a dependent chain. `stop-at-first-match` may save requests but must not be used where later requests/extractors are required.

## Raw requests

```yaml
http:
  - raw:
      - |
        POST /api/session HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        username=change-me&password=change-me
```

Rules:

- Keep request line, headers, one blank separator line, and body exact.
- Use `Host: {{Hostname}}` to retain non-default ports.
- Nuclei normalizes LF to CRLF in safe raw parsing, but do not rely on normalization for byte-sensitive tests.
- A blank raw request URI (`GET HTTP/1.1`) tells the parser to use the input path/query. `disable-path-automerge` changes merging behavior; validate it on the deployed version.
- Helpers work inside raw text, for example `{{base64('username:password')}}`.
- Ordinary `raw` is not `unsafe`. `unsafe: true` uses rawhttp and accepts malformed requests.
- Use `|+` only when trailing line breaks carry wire meaning.

Multiple raw strings in one request object execute sequentially:

```yaml
http:
  - raw:
      - |
        GET /login HTTP/1.1
        Host: {{Hostname}}

      - |
        GET /account HTTP/1.1
        Host: {{Hostname}}

```

A plain matcher may evaluate on each response. Use an internal extractor and/or numbered response DSL when success depends on a specific sequence.

## Paths, redirects, and cookies

Redirects are off by default. Fields:

- `redirects: true`: follow redirects.
- `host-redirects: true`: same-host redirects only; preferred for scoped/authenticated checks.
- `protocol-redirects: true`: prevent cross-scheme redirect changes when redirects are enabled.
- `max-redirects`: cap the chain; runtime default when following is version-dependent.

Redirect settings belong to the containing HTTP request object, not one individual raw entry. Cross-host redirects can expand scope and leak Authorization/cookies.

Current engines reuse cookies by default across request chains. The legacy `cookie-reuse: true` field is deprecated. Use:

```yaml
disable-cookie: true
```

only when each request must be isolated.

## Sequential requests and state

Named internal extractors pass values forward:

```yaml
http:
  - raw:
      - |
        GET /login HTTP/1.1
        Host: {{Hostname}}

      - |
        POST /profile HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        csrf={{csrf}}&action=read

    extractors:
      - type: regex
        name: csrf
        part: body
        group: 1
        internal: true
        regex:
          - 'name="csrf" value="([A-Za-z0-9_-]+)"'

    matchers:
      - type: dsl
        dsl:
          - "status_code_2 == 200 && contains(body_2, 'change-me-proof')"
```

The extractor must run on the response that contains the token before interpolation in the next request. If concurrency/payloads are added, dynamic extraction may force sequential behavior; validate actual execution.

Use `iterate-all: true` only when every extracted value should drive a later request. This can multiply traffic.

## Numbered response conditions

Current Nuclei automatically preserves response history when DSL or `part` references a suffixed field such as `_1` or `_2`; explicit `req-condition` remains in schema but is deprecated.

```yaml
matchers:
  - type: dsl
    dsl:
      - "status_code_1 == 404 && status_code_2 == 200"
      - "contains(body_2, 'change-me-specific-proof')"
    condition: and
```

Numbering is 1-based. Unsuffixed fields refer to the response currently evaluated. Common suffixed fields include `status_code_N`, `body_N`, `header_N`, `duration_N`, and `content_length_N`.

Holding history costs memory. Current validation rejects numbered request-condition logic combined with race or fuzzing. Use Flow or redesign when these models collide.

## Request annotations

Annotations are special lines immediately before a raw request line.

### `@Host:`

Changes the actual network destination, not just the RFC `Host` header:

```text
@Host: https://api.authorized.example:443
GET /path HTTP/1.1
Host: api.authorized.example
```

Accepted forms include a domain, domain with port, or HTTP(S) URL. This can cross the original target boundary; require explicit authorization for the annotated destination.

### `@tls-sni:`

Overrides TLS SNI. Values can be literal, `request.host`, or `interactsh-url` in supported engines. Keep the logical host, destination, and SNI intentionally aligned or intentionally different.

### `@timeout:`

Sets a Go-style duration such as `25s` or `2m` for one raw request. Current source caps this annotation at five minutes. Keep timeouts bounded.

### `@once`

Current source supports `@once` to execute that raw request once rather than once per payload combination. It is newer than the legacy page; validate against the installed engine.

## Authentication

Prefer the CLI secret file (`-sf`) for reusable scoped authentication. Template HTTP options include:

- `skip-secret-file: true`: do not apply configured secret material to this request.
- `digest-username`, `digest-password`: digest auth fields. Prefer runtime variables, not committed values.
- Normal scoped headers/cookies from a secret file.
- Client certificates from CLI `-cc`, `-ck`, and `-ca`.

Use host-only redirects with credentials. Avoid `-debug`, proxy, trace, or raw output unless secrets are redacted.

## Pooling and pipelining

### Payload connection pooling

`threads` with payloads enables parallel request execution and connection pooling. Do not set `Connection: close`; it defeats reuse. Calculate lockout/load implications before increasing threads.

### HTTP/1.1 pipelining

```yaml
pipeline: true
pipeline-concurrent-connections: 1
pipeline-requests-per-connection: 2
```

Pipelining sends several requests on persistent connections and may fall back when unsupported. It is not a sequencing mechanism for dependent extractors. Large values in documentation are demonstrations, not defaults. Confirm support and use conservative values.

Do not combine pipelining with race mode. See [advanced-http.md](advanced-http.md) for unsafe framing and race conditions.

## HTTP response fields

Useful matcher/extractor/DSL data includes:

- `status_code`
- `body`
- `header` / `all_headers`
- `content_length`
- `duration` in seconds
- `request`, `response`, `raw`, `all`
- `cookies_from_response`
- `headers_from_response`
- template/host/matched event metadata

Default word/regex part is usually `body`; specify the narrowest meaningful part. Header names exposed to DSL are normalized according to engine conventions; inspect `-svd` for exact variables.

## Design checklist

- Use `http`, not `requests`.
- Choose model or raw, never both in one object.
- Use `RootURL` vs `BaseURL` intentionally.
- Keep raw blank lines and Host correct.
- Scope redirects and credentials.
- Assume cookie reuse unless disabled.
- Extract dynamic state internally and correlate the terminal response.
- Use numbered fields only for actual cross-response logic.
- Avoid `Connection: close` when pooling is desired.
- Treat `@Host`, OAST SNI, unsafe requests, pipeline, and race as elevated features.
- Validate strictly, inspect rendered requests, and test positive plus negative controls.

Sources: [legacy base HTTP](https://nuclei.mintlify.app/template-guide/http/base-http), [legacy raw HTTP](https://nuclei.mintlify.app/template-guide/http/raw-http), [legacy advanced HTTP](https://nuclei.mintlify.app/template-guide/http/advance-http), [current HTTP docs](https://docs.projectdiscovery.io/templates/protocols/http), and the [current schema](https://github.com/projectdiscovery/nuclei/blob/main/nuclei-jsonschema.json).
