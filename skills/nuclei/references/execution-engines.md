# Headless, JavaScript, Flow, code, and multi-engine execution

## Contents

- [Keep the runtimes distinct](#keep-the-runtimes-distinct)
- [Headless schema](#headless-schema)
- [Headless actions](#headless-actions)
- [Headless selectors and operators](#headless-selectors-and-operators)
- [JavaScript protocol](#javascript-protocol)
- [JavaScript module inventory](#javascript-module-inventory)
- [Flow](#flow)
- [Code protocol](#code-protocol)
- [Signing and trust](#signing-and-trust)
- [Engine checklist](#engine-checklist)

## Keep the runtimes distinct

| Feature | Runtime | Meaning of JavaScript/code |
|---|---|---|
| `headless` | Chromium | Page-context JS with DOM/browser APIs. |
| `javascript` | Embedded Goja | Nuclei-specific protocol runtime with `nuclei/*` modules; not Node/npm. |
| `flow` | Embedded Goja | Orchestration of template protocol blocks and context. |
| `code` | External interpreter/process or current optional Docker sandbox | Runs on the scanner host/container; highest trust risk. |

Use the least powerful engine capable of proving the condition.

## Headless schema

```yaml
headless:
  - id: browser-check
    user_agent: default
    steps:
      - action: navigate
        args:
          url: "{{BaseURL}}"
      - action: waitvisible
        args:
          selector: "[data-testid='change-me-ready']"
          timeout: 5
      - action: script
        name: proof
        args:
          code: |
            () => document.querySelector("[data-testid='change-me-status']")?.textContent || ""

    matchers:
      - type: word
        part: proof
        words:
          - "change-me-safe-proof"
```

Fields include `id`, `steps`, `payloads`, `attack`, `user_agent`, `custom_user_agent`, `stop-at-first-match`, `fuzzing`, `disable-cookie`, legacy `cookie-reuse`, and operators. Runtime requires `-headless`. Current controls include `-page-timeout`, `-sb` (show browser), `-ho` (Chrome options), `-sc` (system Chrome), and `-cdpe` (remote CDP), plus `-hbs`/`-headc` concurrency. A remote CDP endpoint crosses a scanner/browser trust boundary and can expose page data, credentials, downloads, and browser control; use only an approved authenticated endpoint.

Each step has `action`, optional `name`/`description`, and `args`. Quote templated args.

## Headless actions

Run `nuclei -lha` for the exact installed inventory. Current v3 source implements:

### Navigation and input

- `navigate`: `url`. Target query parameters may be merged with target values taking precedence in current source.
- `click`, `rightclick`: element selector; implementation scrolls it into view.
- `text`: selector plus `value`.
- `keyboard`: `keys`; carriage return represents Enter.
- `select`: target select element, `value`, optional selected state; option matching can use text, regex, or CSS semantics.
- `time`: selector plus RFC3339 timestamp.
- `files`: selector plus comma-separated local paths; requires local-file permission.

### Script and extraction

- `script`: browser-context `code`; optional `hook: true` installs an evaluate-on-new-document hook and also evaluates immediately. A step `name` stores the returned value.
- `extract`: selector plus `name`; text by default, or `target: attribute` plus `attribute`.
- `getresource`: selector plus `name` for resource/source data.
- `screenshot`: optional `to`, `fullpage`, `mkdir`. Current source appends `.png`, refuses overwrite, and limits paths without local-file access.

### Waits

- `waitload`: browser load lifecycle.
- `waitdom`: DOMContentLoaded.
- `waitfcp`: first contentful paint.
- `waitfmp`: first meaningful paint.
- `waitidle`: network idle.
- `waitstable`: stable page; current args include duration and timeout.
- `waitvisible`: selector with optional timeout/poll interval.
- `waitevent`: CDP event and optional maximum duration; register before the navigation it should observe.
- `waitdialog`: accept dialog, with optional max duration; named output also exposes type/message in current source.
- `sleep`: integer seconds or current supported duration strings. Prefer explicit state waits.

### Request/response mutation and debug

- `setmethod`: one-shot request method change.
- `addheader`: request/response header without overwrite.
- `setheader`: set/overwrite request/response header.
- `deleteheader`: remove request/response header.
- `setbody`: replace request/response body.
- `debug`: slow motion and browser event tracing for subsequent actions.

Header/body hooks alter application behavior and may create artificial findings. Use only when the test requires them and explain the altered condition.

## Headless selectors and operators

Selector modes:

- Default/CSS: `selector`.
- XPath: `by: xpath`/`x` plus `xpath`.
- Regex text: `by: regex`/`r`, CSS selector, and `regex`.
- JavaScript: `by: js` plus code returning an element.
- Search: `by: search` plus `query`; first result wins.

Prefer stable semantic/data attributes over absolute XPath.

Current matcher map uses:

- `data` for final HTML, with aliases empty/body/`resp`.
- `req` for rendered action/request trace.
- `header`, `status_code`, `history`.
- named action outputs such as `proof`.
- template/context values.

The legacy guide's `request`/`raw` table is stale. Validate aliases on the installed version. Named script/extract outputs are most reliable.

Headless can navigate arbitrary URLs, submit forms, upload local files, write screenshots, execute page code, and retain browser state. Review every action. Avoid root Chrome where sandboxing is disabled.

## JavaScript protocol

Current shape:

```yaml
javascript:
  - id: service-check
    init: |
      set("changeMe", "value");
    pre-condition: |
      isPortOpen(Host, Port);
    args:
      Host: "{{Host}}"
      Port: "22"
    code: |
      var net = require("nuclei/net");
      var conn = net.Open("tcp", Host + ":" + Port);
      conn.SetTimeout(5);
      var response = conn.RecvString();
      conn.Close();
      response;

    matchers:
      - type: dsl
        condition: and
        dsl:
          - "success == true"
          - "contains(response, 'change-me-banner')"
```

Fields: `id`, one-time `init`, per-target/port `pre-condition`, `args`, `code`, `payloads`, `attack`, `threads`, `stop-at-first-match`, and operators.

Semantics:

- Args become JS globals after template rendering. `Port` is special and can select supported comma-separated ports; `exclude-ports` is another special arg.
- `init` runs once during setup. `set` adds an arg/context value; `updatePayload` replaces an existing payload set.
- `pre-condition` runs before payload expansion for each target/selected port and gates `code`.
- Last JS expression/export becomes `response`.
- JavaScript truthiness becomes `success`.
- Exceptions/timeouts populate `error`.
- Default operator part is `response`; event data also includes host/type/matched, args, payloads, and context.

The runtime is Goja, not Node. Do not use npm imports. For portability, prefer ES5.1 forms (`var`, indexed loops, `indexOf`) unless the installed engine is tested for newer syntax.

## JavaScript module inventory

Consult the [official generated JS API](https://projectdiscovery.github.io/js-proto-docs/) before using exact methods. Current documented modules include:

- `nuclei/bytes`: buffers, bytes/hex/hexdump, length, pack, string, writes.
- `nuclei/fs`: permitted directory listing and file reads.
- `nuclei/goconsole`: log/warn/error printer.
- `nuclei/ikev2`: IKE messages and payload encoding.
- `nuclei/kerberos`: user enumeration.
- `nuclei/ldap`: LDAP detection/metadata.
- `nuclei/mssql`, `nuclei/mysql`, `nuclei/postgres`: detection, connection, database/query methods as documented.
- `nuclei/net`: `Open`, `OpenTLS`; connection send/receive/hex/string/timeout/close methods.
- `nuclei/oracle`: Oracle detection.
- `nuclei/pop3`, `nuclei/smtp`, `nuclei/telnet`, `nuclei/vnc`: service detection.
- `nuclei/rdp`: RDP detection/auth checks.
- `nuclei/redis`: connection, auth/server info, Lua support.
- `nuclei/rsync`: rsync detection.
- `nuclei/smb`: SMB info, shares, metadata, SMBGhost detection.
- `nuclei/ssh`: connection, info mode, key auth.
- `nuclei/structs`: binary pack/unpack/size.

Current globals include `Rand`, `RandInt`, `ToBytes`, `ToString`, `getNetworkPort`, `isPortOpen`, and `log`.

The narrative guide mentions FTP but the current generated inventory does not expose an FTP module. Do not invent modules/methods. Bound socket reads/timeouts and close connections. Database/auth/module calls can change state or trigger lockouts; prefer detection/info methods.

## Flow

Flow is a top-level orchestration program:

```yaml
flow: http("probe") && http("verify")

http:
  - id: probe
    method: GET
    path:
      - "{{RootURL}}/change-me-probe"
    matchers:
      - type: status
        status: [200]
        internal: true

  - id: verify
    method: GET
    path:
      - "{{RootURL}}/change-me-verify"
    matchers:
      - type: word
        part: body
        words:
          - "change-me-specific-proof"
```

Protocol calls can be selected by named ID or current 1-based index. Prefer IDs because they survive reordering. No-argument calls execute all request blocks for that protocol in sequence. Current callbacks return true when a matcher matched, or when a successfully executed request has no matchers; normal JS `&&`/`||` short-circuit.

After a protocol call, internal extracts/response context are exported, variables are re-evaluated, and the `template` object is refreshed.

Bindings:

- `template`: current runtime context, including input vars, response exports, internal extracts, and `set` values.
- `set(name, value)`: write context for later `{{name}}` rendering.
- `iterate(...values)`: skip null and flatten one slice level into an array. It has no separator semantics despite a legacy example.
- `log(value)`: debug-print and return value.
- `Dedupe`: `Add(...values)` and unordered `Values()`.

Example loop:

```yaml
flow: |
  ssl();
  var values = iterate(template["ssl_subject_cn"], template["ssl_subject_an"]);
  var seen = new Dedupe();
  seen.Add(values);
  var hosts = seen.Values();
  for (var i = 0; i < hosts.length; i++) {
    set("vhost", hosts[i]);
    http("vhost-check");
  }
```

Normalize wildcard names/trailing dots and filter values to authorized scope before turning extracted hostnames into requests. Dedupe order is not stable.

Use internal matchers as Flow gates and internal extractors for state. Do not rely on stale zero-based index documentation.

## Code protocol

```yaml
code:
  - id: local-check
    engine:
      - python3
      - python
    pattern: "*.py"
    args:
      - "--safe-mode"
    pre-condition: |
      IsLinux() || IsOSX()
    source: |
      import sys
      value = sys.stdin.read().strip()
      print("change-me-result" if value else "")

    matchers:
      - type: word
        part: response
        words:
          - "change-me-result"
```

Semantics:

- `engine`: ordered interpreter fallback list.
- `source`: inline code or referenced source file.
- `pattern`: temporary source name/extension.
- `args`: interpreter/program arguments.
- Target input arrives on stdin.
- Template/input/dynamic variables are exported to the subprocess environment.
- Trimmed stdout becomes `response`; stderr is separate. Empty/body operator parts normalize to response in current source.
- `pre-condition` is Goja using OS/architecture helpers, not shell.
- Current schema supports optional Docker `sandbox` with `image` and `working-dir`.

Code can read secrets from environment/files, run child processes, modify the scanner, and contact arbitrary systems. Use only when native protocols cannot express the check. Prefer an approved container sandbox, minimal interpreter args/environment, non-root execution, read-only filesystem, no unnecessary network, and an external timeout.

## Signing and trust

- Code templates require explicit `-code` and a verified signature in current engines.
- Starting with Nuclei v3.11.0, every custom `javascript:` template also requires a verified signature; unsigned JavaScript is skipped during direct loading and from workflows. Pure `flow:` without a `javascript:` block is unaffected.
- Signing uses ECDSA; `nuclei -t template.yaml -sign` manages user keys according to current configuration/help.
- Every content edit invalidates the digest.
- Referenced code source is included in signing; payload/helper files may not be.
- Local-file access behavior affects referenced-file verification.
- Another signer's code template cannot be silently re-signed. Review it, intentionally remove the old digest only when taking ownership, then sign your trusted copy.
- Signature proves integrity/provenance, not harmlessness.
- Do not hide signature warnings or enable unsigned templates by default.
- Official JavaScript templates are pre-signed. Review and sign private/custom JavaScript only after its final edit, then repeat after every content change.

Review source, imports/modules, args, environment use, filesystem/network effects, output, referenced files, and data egress before signing.

## Engine checklist

- Prefer native protocol → Flow → headless/JavaScript → code.
- Run `nuclei -lha` for current browser actions and JS API docs for modules.
- Use named request IDs and named browser outputs.
- Prefer explicit browser waits over sleeps and stable selectors over absolute XPath.
- Keep local file/screenshot/upload access disabled unless required.
- Bound browser, socket, payload, and external process execution.
- Use portable Goja syntax unless newer syntax is verified.
- Keep extracted/generated destinations inside authorized scope.
- Require signed, reviewed JavaScript; require signed, reviewed code and explicit `-code`.
- Validate strict syntax and test in an isolated positive/negative lab.

Sources: [legacy headless](https://nuclei.mintlify.app/template-guide/headless), [legacy JavaScript](https://nuclei.mintlify.app/template-guide/javascript), [legacy Flow](https://nuclei.mintlify.app/template-guide/flow), [legacy code](https://nuclei.mintlify.app/template-guide/code), [current JS API](https://projectdiscovery.github.io/js-proto-docs/), and [current schema](https://github.com/projectdiscovery/nuclei/blob/main/nuclei-jsonschema.json).
