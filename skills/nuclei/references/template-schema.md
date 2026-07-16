# Template structure and schema

## Contents

- [Canonical skeleton](#canonical-skeleton)
- [Top-level fields](#top-level-fields)
- [Info and classification](#info-and-classification)
- [Protocol field index](#protocol-field-index)
- [Variables, constants, and preprocessors](#variables-constants-and-preprocessors)
- [Built-in input variables](#built-in-input-variables)
- [Multi-protocol context](#multi-protocol-context)
- [YAML and schema rules](#yaml-and-schema-rules)

Use the release-matched `nuclei-jsonschema.json` for exact machine-readable syntax. This reference is a compact field map based on the current official schema.

## Canonical skeleton

```yaml
id: vendor-product-check

info:
  name: Vendor Product - Specific Check
  author: your-handle
  severity: info
  description: |
    Describe exactly what is detected and what is not proven.
  impact: |
    Describe impact only when the finding is confirmed.
  remediation: |
    Provide a specific, supportable fix.
  reference:
    - https://vendor.example/advisory
  classification:
    cve-id: CVE-YYYY-NNNN
    cwe-id: CWE-NNN
    cvss-metrics: CVSS:3.1/...
    cvss-score: 0.0
  metadata:
    verified: false
  tags: vendor,product,check

variables:
  marker: "{{rand_base(8)}}"

http:
  - method: GET
    path:
      - "{{RootURL}}/change-me"

    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: word
        part: body
        words:
          - "change-me-specific-proof"
```

Replace every placeholder and remove unsupported metadata. A structurally valid placeholder is not a valid vulnerability detector.

## Top-level fields

| Field | Meaning |
|---|---|
| `id` | Unique template ID. Current pattern: `^([a-zA-Z0-9]+[-_])*[a-zA-Z0-9]+$`; no spaces or leading/trailing separator. |
| `info` | Human and machine-readable finding metadata. |
| `flow` | JavaScript-like execution program coordinating request blocks. |
| `http` | HTTP request objects. Deprecated alias: `requests`. Never emit both. |
| `dns` | DNS request objects. |
| `tcp` | Network/TCP request objects. Deprecated alias: `network`. |
| `file` | Local filesystem request objects. |
| `headless` | Browser action objects. |
| `ssl` | TLS/SSL inspection request objects. |
| `websocket` | WebSocket request objects. |
| `whois` | WHOIS request objects. |
| `javascript` | Nuclei JavaScript runtime requests. |
| `code` | External interpreter code requests. |
| `workflows` | Workflow nodes in a workflow document. |
| `variables` | Template variables; strings or evaluated helper expressions. |
| `constants` | Immutable scalar configuration. |
| `self-contained` | Mark request content independent of a normal target; requires runtime opt-in. |
| `stop-at-first-match` | Stop the template after a first match; may break dependent logic. |
| `signature` | Legacy request-signature mechanism; current schema only lists AWS and recommends code for cloud checks. |

Current schema formally requires top-level `id` and `info`, and `info.name` plus `info.author`. Ordinary security templates should also include a valid `severity`; workflow examples sometimes use `info` metadata without it.

## Info and classification

`info` fields:

- `name`: concise `Vendor Product - Weakness` summary.
- `author`: one value or comma-separated/list values. Credit the template author and original researcher accurately.
- `severity`: `info`, `low`, `medium`, `high`, `critical`, or `unknown` in the current schema.
- `description`: scope, affected condition, and what the template proves.
- `impact`: consequence of successful exploitation, not generic fear language.
- `remediation`: precise vendor-supported mitigation or upgrade.
- `reference`: primary advisory, vendor bulletin, CVE/NVD, and technical research URLs.
- `tags`: specific searchable categories, comma-separated or list form.
- `metadata`: extra values such as asset-search queries, product/vendor, or evidence-backed `verified` status.
- `classification`: standardized vulnerability identifiers and risk data.

Classification fields:

- `cve-id`, `cwe-id`: string or multiple values.
- `cvss-metrics`, `cvss-score`: keep vector and numeric score consistent.
- `epss-score`, `epss-percentile`: time-sensitive; source and update them rather than guessing.
- `cpe`: affected product identifier.

Do not set repository-maintained values such as `max-request` manually when the official tooling calculates them. Do not mark `verified: true` without a known positive test and retained evidence.

## Protocol field index

All request protocols support matchers, extractors, and `matchers-condition` unless a release-specific schema says otherwise.

### HTTP

Core: `path`, `raw`, `id`, `name`, `method`, `headers`, `body`, `payloads`, `attack`.

Execution: `threads`, `race`, `race_count`, `pipeline`, `pipeline-concurrent-connections`, `pipeline-requests-per-connection`, `unsafe`, `max-size`, `read-all`, `stop-at-first-match`.

State/routing: `disable-cookie`, legacy `cookie-reuse`, `redirects`, `host-redirects`, `protocol-redirects`, `max-redirects`, `digest-username`, `digest-password`, `skip-secret-file`, `disable-path-automerge`.

Advanced: `fuzzing`, `analyzer`, `pre-condition`, `pre-condition-operator`, `req-condition` (deprecated in favor of automatic numbered-response detection), `iterate-all`, `skip-variables-check`, `self-contained`, `signature`, `global-matchers`.

Method enum in the current schema: `GET`, `HEAD`, `POST`, `PUT`, `DELETE`, `CONNECT`, `OPTIONS`, `TRACE`, `PATCH`, `PURGE`, `DEBUG`.

### DNS

`id`, `name`, `type`, `class`, `retries`, `recursion`, `resolvers`, `trace`, `trace-max-recursion`, `payloads`, `attack`, `threads`.

Current type enum: `A`, `NS`, `DS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `AAAA`, `CAA`, `TLSA`, `ANY`, `SRV`.

### TCP

`id`, `host`, `port`, `exclude-ports`, `inputs`, `read-size`, `read-all`, `payloads`, `attack`, `threads`, `stop-at-first-match`.

Each input has `data`, `type` (`text` or `hex`), optional immediate `read`, and optional `name` for the captured part.

### File

`id`, `extensions`, `denylist`, `max-size`, `archive`, `mime-type`, `no-recursive`. Current CLI requires `-file` to load these templates.

### Headless

`id`, `steps`, `user_agent` (`off`, `default`, `custom`), `custom_user_agent`, `payloads`, `attack`, `stop-at-first-match`, `fuzzing`, `disable-cookie`, legacy `cookie-reuse`.

### SSL

`id`, `address`, `min_version`, `max_version`, `cipher_suites`, `scan_mode`, `tls_version_enum`, `tls_cipher_enum`, `tls_cipher_types`.

### WebSocket

`id`, `address`, `headers`, `inputs`, `payloads`, `attack`. Each input has `data` and optional `name`.

### WHOIS

`id`, `query`, `server`.

### JavaScript

`id`, `init`, `pre-condition`, `args`, `code`, `payloads`, `attack`, `threads`, `stop-at-first-match`.

Custom `javascript:` templates require a valid signature on Nuclei v3.11+ and are otherwise skipped. This does not apply to a template that only uses top-level `flow:` to coordinate native protocol requests.

### Code

`id`, `engine`, `source`, `args`, `pattern`, `pre-condition`, and optional `sandbox` with `working-dir`/`image`. Code templates require review, a valid signature, and explicit runtime `-code`.

### Workflows

A node has `template` or `tags`, optional `matchers`, and optional recursive `subtemplates`. A workflow matcher has `name`, `condition`, and `subtemplates`. See [workflows-editor.md](workflows-editor.md) for execution caveats not captured by schema.

## Variables, constants, and preprocessors

Template-level variables are calculated values that remain stable for the template execution:

```yaml
variables:
  product_path: "/status"
  marker: "{{to_lower(rand_base(8))}}"
```

Supported protocols historically included HTTP, DNS, headless, and network; current engines expose template context more broadly. Validate interpolation in the selected protocol and inspect `-svd` when uncertain.

Constants store immutable scalar values and can be overridden according to current engine rules; use them for template configuration, not secrets.

`{{randstr}}` is a load-time preprocessor: one random ID remains stable throughout a template run. `{{randstr_1}}`, `{{randstr_2}}`, and so on create separately stable markers. It can appear in requests and matchers, making correlation straightforward.

Payload variables are request generators, not ordinary constants. Their cardinality is governed by `batteringram`, `pitchfork`, or `clusterbomb`.

## Built-in input variables

For `https://example.com:443/foo/bar.php`:

| Variable | Representative value |
|---|---|
| `BaseURL` | `https://example.com:443/foo/bar.php` |
| `RootURL` | `https://example.com:443` |
| `Hostname` | `example.com:443` |
| `Host` | `example.com` |
| `Port` | `443` |
| `Path` | `/foo` |
| `File` | `bar.php` |
| `Scheme` | `https` |
| `FQDN` | Fully qualified DNS name for DNS templates |

Variables are case-sensitive. Use `RootURL` for origin-root probes when input may include a path. Use `Hostname` in raw HTTP `Host` headers so non-default ports survive.

## Multi-protocol context

A multi-protocol template contains normal protocol blocks in one YAML document; there is no `multi:` key.

- Blocks execute serially in YAML order and later blocks can consume earlier response fields.
- Automatic context names use `protocol_field`, such as `dns_cname`, `ssl_subject_cn`, `http_body`, or `code_response`.
- Named internal extractors create stable custom context values.
- A failing protocol stops the remaining chain.
- Repeating the same protocol later in one chain is unsupported in the documented model.
- YAML key order is operational here; do not run a formatter that alphabetically reorders protocol blocks.
- Normalize values such as the trailing dot on DNS CNAMEs before exact comparison.
- Use Flow for loops/branching and workflows to invoke separate templates conditionally.

## YAML and schema rules

- Use spaces, not tabs, for YAML indentation.
- Quote scalars containing `:`, `#`, braces, leading special characters, or values YAML may coerce.
- Single-quoted YAML keeps backslashes literal; double-quoted regexes require YAML escaping.
- Use `|` for multiline raw requests. Use `|+` only when retained trailing newlines are part of exact wire framing.
- Preserve the blank line between raw HTTP headers and body.
- Do not mix model `path` and `raw` in one HTTP object.
- Schema `additionalProperties: false` means a misspelled field should fail strict validation. Do not bypass that with `-nss`.
- Exact enums and fields evolve. Validate with the same engine version that will execute the template.

Sources: [legacy template details](https://nuclei.mintlify.app/template-guide/template-details), [legacy variables](https://nuclei.mintlify.app/template-guide/variables), [legacy preprocessors](https://nuclei.mintlify.app/template-guide/preprocessors), [current schema](https://github.com/projectdiscovery/nuclei/blob/main/nuclei-jsonschema.json), and [current template structure](https://docs.projectdiscovery.io/templates/structure).
