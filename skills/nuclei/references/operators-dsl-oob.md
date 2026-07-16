# Matchers, extractors, DSL helpers, and OOB

## Contents

- [Matcher model](#matcher-model)
- [Matcher types](#matcher-types)
- [Extractor model](#extractor-model)
- [Dynamic extraction](#dynamic-extraction)
- [DSL response data](#dsl-response-data)
- [Helper inventory](#helper-inventory)
- [Helper caveats](#helper-caveats)
- [Interactsh and OOB](#interactsh-and-oob)
- [False-positive checklist](#false-positive-checklist)

## Matcher model

Two condition levels are independent:

```yaml
matchers-condition: and   # joins matcher objects
matchers:
  - type: word
    condition: or         # joins values inside this matcher
    part: body
    words:
      - "specific-marker-a"
      - "specific-marker-b"
  - type: status
    status: [200]
```

Both default to OR. Use request-level AND to combine independent evidence. Important fields:

- `type`: required; `word`, `regex`, `binary`, `status`, `size`, `dsl`, or `xpath`.
- `part`: protocol-specific response area; ordinary non-DSL matchers default to body.
- `condition`: relation among entries inside one matcher.
- `negative`: invert the final matcher result.
- `name`: branch/result name. Prefer lowercase hyphenated names; avoid spaces/underscores.
- `case-insensitive`: current schema/runtime supports it for word matchers.
- `encoding`: documented `hex` decoding for word values.
- `match-all`: collect all matching snippets; it does not replace Boolean `condition: and`.
- `internal`: expose the Boolean for Flow/context but suppress its own result event.

Do not populate fields unrelated to a matcher type. Strict validation rejects incompatible type-specific data.

## Matcher types

### Word

Substring search over a chosen part. Values may contain rendered variables/helpers. Use product- and condition-specific markers; generic words such as `error`, `admin`, or `login` are weak.

### Regex

Uses Go/RE2-compatible regular expressions. Lookahead and lookbehind are unsupported. Prefer YAML single quotes to keep backslashes literal. Use bounded patterns and a narrow response part.

### Binary

Each value is hexadecimal decoded and searched in response bytes. Invalid hex fails compilation. Use for magic bytes/protocol signatures, not text that is easier to read as a word matcher.

### Status and size

Exact integer membership. Multiple values are alternatives, not a numeric range or logical AND. Status alone rarely proves a vulnerability.

### DSL

Every matcher expression must evaluate to Boolean:

```yaml
matchers:
  - type: dsl
    condition: and
    dsl:
      - "status_code == 200"
      - "len(body) < 2048"
      - "contains(to_lower(all_headers), 'application/json')"
```

Use `SHOW_DSL_ERRORS=true` when troubleshooting suppressed missing-parameter errors. Keep expressions deterministic; I/O or sleep helpers in matchers can destroy scan performance.

### XPath

Runs XPath against XML when content begins as XML, otherwise HTML. A query succeeds when it returns nodes. With `condition: and`, all queries must return nodes; default OR accepts any.

### Global matchers

An HTTP request with `global-matchers: true` contributes no request; its matchers/extractors inspect HTTP responses emitted by other templates. It requires runtime `-egm`, is HTTP-only in current docs, and can create large amounts of cross-template output. Keep opt-in and narrowly matched.

## Extractor model

Fields:

- `type`: `regex`, `kval`, `json`, `xpath`, or `dsl`.
- `name`: output/context variable name.
- `part`: protocol-specific source.
- `internal`: suppress final output and expose the value to later logic.
- `regex`, `group`: regex patterns and capture selection.
- `kval`: normalized header/cookie keys.
- `json`: gojq expressions.
- `xpath`, `attribute`: node text or selected attribute.
- `dsl`: value-producing expressions; nonempty values are stringified.
- `case-insensitive`: current support is for `kval`, affecting compared/extracted string values.

### Regex extractor

- `group: 0` or omission returns the whole match.
- `group: N` returns capture N; matches without that group are skipped.
- Values are deduplicated.
- Use one narrow pattern and part; do not dump entire responses accidentally.

### Kval extractor

Header/cookie keys are lowercase with dashes changed to underscores, for example `content-type` → `content_type`.

### JSON extractor

Uses gojq semantics inside Nuclei, not an external `jq` process. Test missing/null/array cases.

### XPath extractor

Without `attribute`, returns node inner text. With it, returns that attribute. Test both real XML and malformed HTML.

## Dynamic extraction

A named internal extractor captures request-time state for later requests:

```yaml
extractors:
  - type: regex
    name: csrf-token
    part: body
    group: 1
    internal: true
    regex:
      - 'name="csrf_token"[^>]+value="([[:alnum:]_-]+)"'
```

Use later as `{{csrf-token}}`. Extraction is ordered. Current engines can also consume an earlier extractor value in a later extractor in the same ordered list.

Pitfalls:

- `internal: true` is required for state capture in the documented dynamic pattern.
- Match the exact response where the value appears.
- Multiple extracted values can create slices or request iteration. Use `iterate-all` only intentionally.
- Concurrency/payload execution may be reduced or constrained by dynamic extractors.
- Extractor names in templates and workflow context should be simple lowercase/hyphenated identifiers; validate interpolation because some contexts normalize names differently.

## DSL response data

HTTP commonly exposes:

- `status_code`, `content_length`, `duration`.
- `body`, `raw`, `all_headers`/`header`.
- normalized response headers such as `content_type`.
- request/response and event metadata.
- numbered history such as `body_1`, `status_code_2` in sequential HTTP logic.

Other protocols expose their own maps: DNS record/section values, TCP data/named reads, SSL certificate/TLS fields, headless action outputs, JavaScript exports, and multi-protocol prefixed context. Use `-debug -svd` rather than guessing a field name.

## Helper inventory

The legacy Mintlify table is incomplete. `nuclei -ldf` is authoritative for the installed binary. Nuclei v3.11.0 exposes the following canonical functions by category; underscore-free aliases may also exist, but prefer canonical names.

### Encoding, binary, and compression

- `base64`, `base64_decode`, `base64_py`
- `hex_encode`, `hex_decode`
- `html_escape`, `html_unescape`
- `url_encode`, `url_decode`
- `gzip`, `gzip_decode`, `gzip_mtime`
- `zlib`, `zlib_decode`, `deflate`, `inflate`
- `zip`, `unpack`, `xor`

### Hash, crypto, and tokens

- `aes_cbc`, `aes_gcm`
- `hmac`
- `md5`, `sha1`, `sha256`, `sha512`, `mmh3`
- `rsa_encrypt`
- `cookie_unsign`
- `generate_jwt`
- `generate_java_gadget`, `generate_dotnet_gadget`

Treat gadget generation and unsigned/forged token helpers as explicit authorized exploit-test primitives, never routine fingerprint helpers.

### String, collection, and conversion

- `concat`, `contains`, `contains_all`, `contains_any`, `equals_any`, `count`
- `starts_with`, `ends_with`, `line_starts_with`, `line_ends_with`
- `join`, `len`, `index`, `padding`
- `remove_bad_chars`, `repeat`, `replace`, `replace_regex`, `reverse`
- `sort`, `split`, `substr`, `uniq`
- `to_bool`, `to_number`, `to_string`, `to_title`, `to_lower`, `to_upper`
- `trim`, `trim_left`, `trim_right`, `trim_prefix`, `trim_suffix`, `trim_space`

### Regex and JSON

- `regex`, `regex_any`, `regex_all`
- `json_minify`, `json_prettify`
- `wappalyzer` for technology fingerprints from response headers/body

### Numeric, version, and time

- `bin_to_dec`, `dec_to_hex`, `hex_to_dec`, `oct_to_dec`
- `compare_versions`
- `date_time`, `to_unix_time`, `unix_time`
- `wait_for`

### Random and network/external

- `rand_base`, `rand_char`, `rand_int`, `rand_ip`
- `rand_text_alpha`, `rand_text_alphanumeric`, `rand_text_numeric`
- `ip_format`
- `resolve`
- `jarm`
- `public_ip`
- `getNetworkPort`
- `print_debug`
- `llm_prompt`

## Helper caveats

- `trim`, `trim_left`, and `trim_right` use a character cutset; use `trim_prefix`/`trim_suffix` for exact text.
- `index` is zero-based.
- `regex` returns Boolean; use a regex extractor to return matching text.
- `compare_versions(version, constraints...)` is appropriate for version ranges; test vendor suffix/pre-release formatting.
- `date_time` supports simplified and Go layouts; simplified `%M`/`%m` meanings differ from common strftime expectations in official examples.
- Decompression helpers enforce version-specific safety limits; still avoid attacker-controlled expansion in high-volume scans.
- `resolve`, `jarm`, `public_ip`, and `llm_prompt` perform I/O. `wait_for` blocks. Do not put them in broad matchers.
- `llm_prompt` sends prompt data to an external provider and requires credentials. Never pass target secrets or enable it implicitly.
- `cookie_unsign` removes a signature representation; do not treat the output as verified authenticity.
- JWT supports many signed algorithms plus `NONE`; never use unsigned tokens except for a deliberately authorized test.
- `randstr` is a template-load preprocessor, not a DSL helper. It is stable throughout the template load; numbered names create distinct stable values.
- Inline `rand_*` may be re-evaluated. Assign to a template variable when the same marker must appear in request and matcher.

## Interactsh and OOB

`{{interactsh-url}}` creates a unique callback hostname and Nuclei correlates the interaction with its request. Current documented parts:

- `interactsh_protocol`: `dns`, `http`, or `smtp`.
- `interactsh_request`: request received by Interactsh.
- `interactsh_response`: response returned by Interactsh.

The legacy introductory prose sometimes says `interact_protocol`; actual examples/runtime use `interactsh_protocol`.

Basic correlation:

```yaml
http:
  - method: GET
    path:
      - "{{RootURL}}/change-me?url=https://{{interactsh-url}}"

    matchers-condition: and
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "http"
      - type: regex
        part: interactsh_request
        regex:
          - '(?i)change-me-unique-marker'
```

OOB operators support word, regex, and DSL. Match the expected protocol; a DNS callback does not prove an HTTP fetch. Use a unique marker when the received request must prove server-side data flow.

Operational considerations:

- Default Interactsh domains are external public services.
- Callback metadata and possibly payload data leave the target environment.
- Use an approved self-hosted server/token for sensitive work.
- Polling and cooldown mean a missing immediate callback is not a definitive negative.
- Disable OAST with `-ni` when policy forbids it.
- Do not exfiltrate file contents or secrets merely to strengthen a check; prove the minimum condition.

## False-positive checklist

- Combine independent status/header/body/protocol evidence with AND.
- Prefer an exact vulnerability proof or randomized correlation over version-only detection.
- Use the narrowest response part.
- Test patched and similar non-vulnerable systems plus generic error pages/honeypots.
- Keep regex bounded and Go-compatible.
- Distinguish `condition` within a matcher from `matchers-condition` across matchers.
- Use internal matchers/extractors only for actual gates/state.
- Confirm dynamic extraction ordering and cardinality.
- Verify OOB protocol and data handling.
- Run `nuclei -ldf`, strict `-validate`, `-debug`, and `-svd` on the deployed engine.

Sources: [legacy matchers](https://nuclei.mintlify.app/template-guide/operators/matchers), [legacy extractors](https://nuclei.mintlify.app/template-guide/operators/extractors), [legacy helpers](https://nuclei.mintlify.app/template-guide/helper-functions), [legacy OOB](https://nuclei.mintlify.app/template-guide/oob-testing), [current matchers](https://docs.projectdiscovery.io/templates/reference/matchers), [current extractors](https://docs.projectdiscovery.io/templates/reference/extractors), and [current helpers](https://docs.projectdiscovery.io/templates/reference/helper-functions).
