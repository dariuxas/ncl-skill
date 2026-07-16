# Advanced HTTP: payloads, DAST, unsafe, race, and smuggling

## Contents

- [Payload generators](#payload-generators)
- [Request cardinality](#request-cardinality)
- [DAST fuzzing schema](#dast-fuzzing-schema)
- [Fuzz filters and preconditions](#fuzz-filters-and-preconditions)
- [Time-delay analyzer](#time-delay-analyzer)
- [Unsafe HTTP](#unsafe-http)
- [Request smuggling](#request-smuggling)
- [Race conditions](#race-conditions)
- [Pipelining](#pipelining)
- [Incompatible combinations](#incompatible-combinations)
- [Review and execution checklist](#review-and-execution-checklist)

These capabilities can create substantial traffic or alter application state. Design locally, validate without a target, and execute only for an explicitly authorized test class and scope.

## Payload generators

Request-scoped payloads may be inline or file-backed:

```yaml
http:
  - method: GET
    path:
      - "{{RootURL}}/search?q={{probe}}"
    payloads:
      probe:
        - "change-me-one"
        - "change-me-two"
    attack: batteringram
```

Placeholders normally use `{{probe}}`. Official material also uses `§probe§`, particularly when helper syntax must construct literal braces; both forms occur in supported examples. Validate the chosen style.

Payload values can use helpers, template variables, named extractor output, `{{interactsh-url}}`, or a relative wordlist path. External paths outside the template directory require deliberate `-lfa` on current engines.

### Attack types

| Attack | Semantics | Approximate combinations |
|---|---|---|
| `batteringram` | One payload set; insert the same current value into all positions. Default. | `N` |
| `pitchfork` | Multiple sets advance together by index. | Zipped length; use equal lists because unequal termination is not clearly portable. |
| `clusterbomb` | Cartesian product of all sets. | Product of list lengths. |

`pitchfork` and `clusterbomb` require more than one payload variable in the documented compiler behavior. The CLI `-at` can override template attack type; never apply it silently.

## Request cardinality

Estimate per target before execution:

```text
ordinary request count
× alternative paths/raw requests
× payload combinations
× fuzzed points (single mode)
× race count
× retries
```

Sequential raw chains often reuse one payload tuple across the whole chain, so a three-request chain with two clusterbomb lists of sizes 4 and 5 is roughly `3 × 4 × 5 = 60` requests per target before retries/redirects.

DAST `single` mode with `P` eligible parameters and `F` fuzz values can generate up to `P × F` mutations. `multiple` typically mutates all eligible points together for each fuzz value. Confirm using `-dfp` and debug traffic.

## DAST fuzzing schema

A fuzzing template mutates parsed input requests and requires explicit current runtime `-dast` (`-fuzz` is deprecated). Because `dast`/`fuzz` safety tags are normally excluded, an exact reviewed custom file may also require `-it ./template.yaml`; do not use broad `-itags` as a shortcut:

```yaml
http:
  - pre-condition:
      - type: dsl
        dsl:
          - "method == 'GET'"

    fuzzing:
      - part: query
        type: replace
        mode: single
        keys-regex:
          - "(?i)redirect|return|next"
        fuzz:
          - "https://change-me.invalid/"

    matchers-condition: and
    matchers:
      - type: status
        status: [301, 302, 303, 307, 308]
      - type: regex
        part: header
        regex:
          - '(?mi)^Location:\s*https://change-me\.invalid/'
```

This starter only detects a controlled redirect response. Use a domain the authorized tester controls and a unique marker.

### Fields

| Field | Current values/meaning |
|---|---|
| `part` | One of `query`, `path`, `header`, `cookie`, `body`, `request`. |
| `parts` | Array of selected parts; newer than the legacy query-only page. |
| `type` | `replace`, `prefix`, `postfix`, `infix`, `replace-regex`. |
| `mode` | `single` or `multiple`. |
| `keys` | Exact parameter-name allowlist. |
| `keys-regex` | Regex allowlist for parameter names. |
| `values` | Regex filter on original values. |
| `fuzz` | Literal/helper/payload values or supported key-value maps. |
| `replace-regex` | Pattern used by regex replacement. |

Parsed key/value behavior:

- Query, headers, and cookies expose natural key/value pairs.
- Path exposes path values/segments.
- JSON, XML, form, and multipart bodies expose parsed elements.
- Unknown/binary bodies may appear as one `value` entry.
- `request` targets the whole request and is appropriate only when the payload/analyzer is designed for it.

Current CLI controls include mutation overrides `-ft`/`-fm`, aggression `-fa`, displayed points `-dfp`, in-scope `-cs`, out-of-scope `-cos`, and parameter-frequency filtering.

## Fuzz filters and preconditions

Use filters to minimize noise and unintended effects:

- `keys`: exact application-specific names.
- `keys-regex`: anchored/case-insensitive families when exact names vary.
- `values`: only mutate values already resembling a URL, number, path, and so on.
- `pre-condition`: request-side matcher-like checks.
- `pre-condition-operator`: relation between multiple preconditions; current default is OR.

Request-side context can include method, path, headers, host/input, and body. Inspect with `-v -svd` for the deployed version. Example:

```yaml
pre-condition:
  - type: dsl
    dsl:
      - "method == 'POST'"
      - "len(body) > 0"
    condition: and
```

Do not mutate every query/body field merely because a legacy example does. Targeted filters reduce account lockouts, invalid transactions, WAF load, and false positives.

## Time-delay analyzer

Current fuzzing supports a regression-based `time_delay` analyzer rather than trusting one slow response:

```yaml
analyzer:
  name: time_delay
  parameters:
    sleep_duration: 5
    requests_limit: 4
    time_correlation_error_range: 0.15
    time_slope_error_range: 0.30
```

Dynamic placeholders include `[SLEEPTIME]` and `[INFERENCE]`. Match analyzer output with a matcher against `part: analyzer` and value `true`; optionally extract analyzer details.

Defaults documented for the current analyzer are 5-second delay, 4 requests, 0.15 correlation error range, and 0.30 slope error range. These are version-sensitive. Timing checks still require a stable lab, tight scope, and a non-timeout baseline.

## Unsafe HTTP

`raw:` describes requests textually. Adding:

```yaml
unsafe: true
```

switches to ProjectDiscovery rawhttp and preserves malformed/non-RFC properties a standard client might normalize or reject. Typical legitimate research uses include duplicate/conflicting framing headers, unusual request targets, CRLF handling, and parser differential checks.

Rules:

- Preserve exact header order, duplicates, blank lines, body bytes, and trailing newline semantics.
- Recalculate `Content-Length` and chunk sizes after every edit.
- Avoid automatic formatters on byte-sensitive content.
- Keep redirects, retries, and concurrency minimal.
- A malformed request can affect shared proxies or other users. Restrict to isolated authorized infrastructure.
- `unsafe` is not the same as pipeline.

## Request smuggling

Smuggling checks test disagreement between front-end and back-end message framing, commonly CL.TE or TE.CL patterns. A high-quality detector needs:

1. A baseline request.
2. One deliberately framed probe with exact bytes.
3. A safe follow-up request.
4. Response-indexed, unique evidence distinguishing a desync from ordinary 404/400 noise.
5. One target/connection at a time in an isolated lab.

Do not copy demonstration lengths after changing payload text. Generic `status_code == 404` or `Unrecognized method` alone is weak; correlate with a unique marker and baseline delta.

Smuggling can poison a shared keep-alive connection and alter unrelated traffic. Do not run it against production shared infrastructure without explicit approval and a contained test plan.

## Race conditions

Nuclei's gate technique sends request bytes up to a final boundary and releases the final bytes together.

### Repeat one request

```yaml
http:
  - raw:
      - |
        POST /change-me-test-endpoint HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded

        marker={{randstr}}
    race: true
    race_count: 2
```

### Coordinate different requests

Put each distinct raw request in the `raw` list, set `race: true`, and set `threads` to the intended distinct request count in the documented model.

The matcher must prove the resulting state, not merely status 200. Use a harmless/reversible lab action, a unique test account, and a safe follow-up read that confirms a duplicate operation or invariant violation.

Race tests can redeem coupons, create duplicate orders, reset credentials, or change balances. Default to a disposable lab/account and the smallest meaningful count. Numbered request-condition DSL cannot be combined with race in current validation.

## Pipelining

Pipelining sends many ordinary HTTP/1.1 requests over a set of persistent connections:

```yaml
pipeline: true
pipeline-concurrent-connections: 1
pipeline-requests-per-connection: 2
```

It is useful for a target explicitly known to support pipelining and independent idempotent probes. Do not copy legacy examples using tens of connections and thousands of queued requests. Do not use `Connection: close`; it defeats reuse. Do not use pipelining for dependent extractor chains or combine it with race.

## Incompatible combinations

Current validation/source imposes important constraints:

- `unsafe` and HTTP fuzzing do not combine.
- Numbered request-condition/history and fuzzing do not combine.
- Numbered request-condition/history and race do not combine.
- Pipelining and race are different execution models; do not combine them.
- Dynamic internal extractors can constrain payload concurrency.
- Fuzzing templates require runtime DAST opt-in and may be filtered by normal template safety defaults.

When a design hits a conflict, split it into stages, use Flow, or use a workflow with a detector and targeted child template.

## Review and execution checklist

- Confirm authorization specifically covers fuzzing/race/desync/OAST as applicable.
- Pin or record the engine version.
- Calculate maximum request cardinality.
- Use exact key/value filters and preconditions.
- Use low DAST aggression, payload concurrency, rate, race count, and connections.
- Use `-dfp` and `-dreq` on a controlled target/proxy before broader execution.
- Use `-cs` and `-cos` for imported/crawled requests.
- Keep wordlists adjacent; enable `-lfa` only intentionally.
- Do not hardcode credentials/cookies; redact output.
- Verify OAST protocol and use self-hosting for sensitive data.
- Validate strict YAML, positive lab behavior, patched negative control, and request count.
- Mark intrusive templates with specific tags and never enable excluded tags implicitly.

Sources: [legacy payloads](https://nuclei.mintlify.app/template-guide/http/http-payloads), [legacy fuzzing](https://nuclei.mintlify.app/template-guide/http/http-fuzzing), [legacy unsafe HTTP](https://nuclei.mintlify.app/template-guide/http/unsafe-http), [current fuzzing overview](https://docs.projectdiscovery.io/templates/protocols/http/fuzzing-overview), [current unsafe HTTP](https://docs.projectdiscovery.io/templates/protocols/http/unsafe-http), and [current race conditions](https://docs.projectdiscovery.io/templates/protocols/http/race-conditions).
