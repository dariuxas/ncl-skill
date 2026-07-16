# DNS, TCP, file, SSL, WebSocket, WHOIS, and multi-protocol

## Contents

- [DNS](#dns)
- [TCP](#tcp)
- [File](#file)
- [SSL](#ssl)
- [WebSocket](#websocket)
- [WHOIS](#whois)
- [Multi-protocol templates](#multi-protocol-templates)
- [Protocol review checklist](#protocol-review-checklist)

Prefer non-invasive metadata/banner/configuration checks. Confirm target/port/file scope before executing.

## DNS

```yaml
dns:
  - name: "{{FQDN}}"
    type: CNAME
    class: inet
    recursion: true
    retries: 2

    matchers:
      - type: word
        part: answer
        words:
          - "change-me.provider.example."
```

Fields:

- `name`: one query name per request object; variables are case-sensitive.
- `type`: current schema lists `A`, `NS`, `DS`, `CNAME`, `SOA`, `PTR`, `MX`, `TXT`, `AAAA`, `CAA`, `TLSA`, `ANY`, `SRV`.
- `class`: commonly `inet`; legacy docs also describe CSNET, CHAOS, HESIOD, NONE, ANY.
- `recursion`: request recursive/fresh resolution as appropriate.
- `retries`: retry count; keep modest.
- `resolvers`: template-specific resolver list.
- `trace`, `trace-max-recursion`: trace behavior in current schema.
- Payload generation: `payloads`, `attack`, `threads`.

Useful parts:

- `answer`: answer section; prefer this for record evidence.
- `rcode`: response code.
- `question`, `ns`, `extra`: message sections.
- `request`, `raw`, `all`, `body`: broader representations.

DNS output commonly contains tabs and trailing dots on FQDN values. Normalize with a DSL helper such as `trim_suffix` before equality. Match a provider marker only in `answer`; otherwise the queried name or authority section can cause a false positive.

Use separate request objects or Flow for multiple query names. Named matchers make provider branches clearer.

## TCP

Use top-level `tcp`, not deprecated `network`:

```yaml
tcp:
  - host:
      - "{{Hostname}}"
    port: "{{Port}}"
    read-size: 1024

    matchers:
      - type: regex
        part: data
        regex:
          - '^change-me-service/[0-9]+\.[0-9]+'
```

Fields:

- `host`: destinations; normally one `{{Hostname}}`. Prefix `tls://` for TLS transport.
- `port`: prefer `{{Port}}` when the user supplied an in-scope port. A fixed service port is acceptable only when that port is explicitly in scope.
- `port`: numeric port, service name, or supported comma-separated candidates in newer engines.
- `exclude-ports`: replacement exclusion list, not an append to built-in reserved ports.
- `inputs`: ordered send/read steps.
- `read-size`: final response bytes to read.
- `read-all`: read until close; use only for reliable close semantics.
- `payloads`, `attack`, `threads`, `stop-at-first-match`.

Input fields:

```yaml
inputs:
  - data: "PING\r\n"
  - read: 4
    name: pong
```

- `data`: bytes/expression to send.
- `type`: `text` (default) or `hex` decoding.
- `read`: immediate bytes to capture at that point.
- `name`: exposes that capture as a matcher/extractor part.

Request-level `read-size` is distinct from input-level `read`; legacy guide examples confuse them.

Parts:

- `data`: final read.
- `raw`, `all`, `body`: all socket data.
- `request`: sent data.
- a named input part: that intermediate capture.

`type: hex` decodes outbound input; matcher `encoding: hex` decodes the matcher pattern. They are independent. Bound reads and timeouts. Prefer banner/version probes over state-changing commands.

Be careful with port resolution:

- Embedding a fixed port directly in `host` can defeat target-supplied ports.
- Prefer one host plus a `port` default.
- Current reserved ports and multi-port behavior are version-sensitive; inspect current docs/schema.
- A target port may override a template default in current engines.

## File

File templates read local paths and require `-file` at runtime:

```yaml
file:
  - extensions:
      - conf
      - ini
    max-size: 1048576
    no-recursive: true

    matchers:
      - type: regex
        regex:
          - '(?mi)^change-me-setting\s*=\s*unsafe$'
```

Fields:

- `extensions`: extensions without a leading dot. `all` still respects a built-in denylist.
- `denylist`: extra excluded extensions.
- `max-size`: maximum file bytes; documented defaults conflict across releases, so set an intentional bound.
- `no-recursive`: do not descend into nested folders.
- `archive`: current schema option for archive handling.
- `mime-type`: current schema option for MIME filtering.
- `id`, matchers, extractors.

Legacy docs limit file operators to word/regex over `all`; current schemas/runtimes may expose more fields. Validate on the installed engine.

Pitfalls:

- `all` is not literally every extension. `txt` is denied in legacy defaults and must be explicitly re-included when needed.
- Too-small `max-size` misses late evidence; unbounded scanning is expensive.
- Narrow extensions and roots reduce false positives and secret exposure.
- `-lfa` expands file access beyond normal template boundaries. Do not enable it by default.
- Findings can contain secrets. Omit/redact raw content and protect output.

## SSL

Current schema supports TLS inspection directly:

```yaml
ssl:
  - address: "{{Host}}:{{Port}}"
    min_version: tls11
    max_version: tls11

    matchers:
      - type: dsl
        dsl:
          - "tls_version == 'tls11'"
```

Fields:

- `address`: target host/port.
- `min_version`, `max_version`: protocol bounds.
- `cipher_suites`: explicit ciphers.
- `scan_mode`: engine-specific scan strategy.
- `tls_version_enum`, `tls_cipher_enum`: enumeration switches.
- `tls_cipher_types`: cipher categories.

Exact accepted version names, response variables, and scan modes are release-sensitive. Inspect official templates/current schema and use `-svd`. Useful output commonly includes certificate subject/issuer/SANs, dates, fingerprints, and negotiated TLS values.

Enumeration can create many handshakes; calculate scope and cost. A handshake failure does not by itself prove secure configuration.

## WebSocket

Current schema shape:

```yaml
variables:
  websocket_origin: "{{replace(replace(RootURL, 'wss://', 'https://'), 'ws://', 'http://')}}"

websocket:
  - address: "{{RootURL}}/change-me-socket"
    headers:
      Origin: "{{websocket_origin}}"
    inputs:
      - data: '{"type":"change-me-ping"}'
        name: ping

    matchers:
      - type: word
        part: response
        words:
          - "change-me-pong"
```

Fields: `id`, `address`, `headers`, `inputs`, `payloads`, `attack`, and generic operators. Each input contains `data` and optional `name`.

Supply a `ws://` or `wss://` input; current engines reject non-WebSocket target schemes before the request address is used. A browser-style `Origin` normally uses the matching HTTP(S) scheme, as derived above, not `ws(s)`. Scope authentication and Origin carefully. Bound message count and avoid subscription/action messages that change state. Validate the starter before treating response parts as portable; WebSocket documentation is less complete than HTTP.

## WHOIS

Current schema shape:

```yaml
whois:
  - query: "{{FQDN}}"
    server: "whois.change-me.example"

    matchers:
      - type: word
        part: body
        words:
          - "change-me-specific-marker"
```

Fields: `id`, `query`, `server`, and generic operators. Use an appropriate WHOIS server and respect its acceptable-use/rate limits. WHOIS output varies by registry and may contain personal data; do not overstate absence or persist unnecessary raw output.

## Multi-protocol templates

There is no `multi:` block. Put ordinary protocol blocks in one YAML document in dependency order:

```yaml
dns:
  - name: "{{FQDN}}"
    type: CNAME
    extractors:
      - type: dsl
        name: exported_cname
        internal: true
        dsl:
          - "cname"

http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: dsl
        dsl:
          - "contains(trim_suffix(exported_cname, '.'), 'change-me.provider.example')"
          - "contains(body, 'change-me-unclaimed-marker')"
        condition: and
```

Execution model:

- Blocks run serially in YAML order; later protocols consume earlier context.
- A protocol failure stops the remaining chain.
- Automatic exported names use `protocol_responseField`, such as `dns_cname`, `ssl_subject_cn`, `http_body`, or `code_response`.
- Named internal extractors provide custom exported variables.
- Data dependencies are forward-only.
- Repeating a protocol later in one chain is unsupported in the documented model.
- Variables are re-evaluated as protocol context grows.
- Use `-debug -svd` to inspect actual exported fields.

YAML key order is operational. Do not alphabetize a multi-protocol template. Put reliable prerequisite steps first; an optional failing step can abort the useful chain.

Use multi-protocol when one finding depends on several protocol observations in one template. Use Flow for loops/branching and a workflow for conditional execution of separate reusable templates.

## Protocol review checklist

- Use current `tcp`, not `network`.
- Select the narrowest response part.
- Bound retries, reads, payloads, threads, enumeration, and file sizes.
- Preserve target-supplied port behavior intentionally.
- Avoid state-changing TCP/WebSocket commands.
- Require `-file` explicitly and limit local roots.
- Normalize DNS trailing dots and protocol-specific formatting.
- Inspect release-specific SSL/WebSocket/WHOIS fields with schema and `-svd`.
- Preserve dependency order in multi-protocol YAML.
- Validate positive, patched, timeout/failure, and similar-product controls.

Sources: [legacy DNS](https://nuclei.mintlify.app/template-guide/dns), [legacy network](https://nuclei.mintlify.app/template-guide/network), [legacy file](https://nuclei.mintlify.app/template-guide/file), [legacy multi](https://nuclei.mintlify.app/template-guide/multi), and [current protocol documentation](https://docs.projectdiscovery.io/templates/protocols).
