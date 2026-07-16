# Documentation index and freshness policy

## Contents

- [Authority order](#authority-order)
- [Requested Mintlify corpus](#requested-mintlify-corpus)
- [Current authoritative sources](#current-authoritative-sources)
- [Known legacy-to-current drift](#known-legacy-to-current-drift)
- [Snapshot provenance](#snapshot-provenance)

## Authority order

Use sources in this order for exact behavior:

1. The installed engine's `nuclei -version`, `nuclei -h`, `nuclei -ldf`, and `nuclei -lha` output.
2. Strict validation by that engine: `nuclei -duc -validate -t template.yaml`.
3. The JSON schema from the matching Nuclei release.
4. Current ProjectDiscovery documentation and current official templates.
5. The requested `nuclei.mintlify.app` corpus below.

The Mintlify corpus is valuable for concepts and examples, but it is a legacy snapshot. Do not use it alone to assert current aliases, defaults, supported values, paths, API endpoints, or opt-in flags.

## Requested Mintlify corpus

Index source: <https://nuclei.mintlify.app/llms.txt>

### Getting started

- [Overview](https://nuclei.mintlify.app/getting-started/overview)
- [Features](https://nuclei.mintlify.app/getting-started/features)
- [Install](https://nuclei.mintlify.app/getting-started/install)
- [Running Nuclei](https://nuclei.mintlify.app/getting-started/running)

### Template fundamentals

- [Introduction](https://nuclei.mintlify.app/template-guide/introduction)
- [Template Details](https://nuclei.mintlify.app/template-guide/template-details)
- [Variables](https://nuclei.mintlify.app/template-guide/variables)
- [Preprocessors](https://nuclei.mintlify.app/template-guide/preprocessors)
- [Helper Functions](https://nuclei.mintlify.app/template-guide/helper-functions)
- [Matchers](https://nuclei.mintlify.app/template-guide/operators/matchers)
- [Extractors](https://nuclei.mintlify.app/template-guide/operators/extractors)
- [OOB Testing](https://nuclei.mintlify.app/template-guide/oob-testing)
- [Multi](https://nuclei.mintlify.app/template-guide/multi)
- [Flow](https://nuclei.mintlify.app/template-guide/flow)
- [Workflows](https://nuclei.mintlify.app/template-guide/workflows)

### HTTP guide

- [Base HTTP](https://nuclei.mintlify.app/template-guide/http/base-http)
- [Raw HTTP](https://nuclei.mintlify.app/template-guide/http/raw-http)
- [Advanced HTTP](https://nuclei.mintlify.app/template-guide/http/advance-http)
- [HTTP Payloads](https://nuclei.mintlify.app/template-guide/http/http-payloads)
- [HTTP Fuzzing](https://nuclei.mintlify.app/template-guide/http/http-fuzzing)
- [Unsafe HTTP](https://nuclei.mintlify.app/template-guide/http/unsafe-http)

### Other protocol and execution guides

- [DNS](https://nuclei.mintlify.app/template-guide/dns)
- [Network](https://nuclei.mintlify.app/template-guide/network)
- [File](https://nuclei.mintlify.app/template-guide/file)
- [Headless](https://nuclei.mintlify.app/template-guide/headless)
- [JavaScript](https://nuclei.mintlify.app/template-guide/javascript)
- [Code](https://nuclei.mintlify.app/template-guide/code)

### Template examples

- [DNS](https://nuclei.mintlify.app/template-example/dns)
- [Network](https://nuclei.mintlify.app/template-example/network)
- [File](https://nuclei.mintlify.app/template-example/file)
- [Headless](https://nuclei.mintlify.app/template-example/headless)
- [Helper functions](https://nuclei.mintlify.app/template-example/helper-functions)
- [Base HTTP](https://nuclei.mintlify.app/template-example/http/base-http)
- [Raw HTTP](https://nuclei.mintlify.app/template-example/http/raw-http)
- [HTTP payloads](https://nuclei.mintlify.app/template-example/http/http-payloads)
- [HTTP fuzzing](https://nuclei.mintlify.app/template-example/http/http-fuzzing)
- [Race conditions](https://nuclei.mintlify.app/template-example/http/http-race-conditions)
- [HTTP smuggling](https://nuclei.mintlify.app/template-example/http/http-smuggling)
- [Workflow](https://nuclei.mintlify.app/template-example/workflow)

### Hosted editor and legacy API

- [Editor introduction](https://nuclei.mintlify.app/editor/introduction)
- [AI assistance](https://nuclei.mintlify.app/editor/ai)
- [Template sharing](https://nuclei.mintlify.app/editor/share)
- [Editor shortcuts](https://nuclei.mintlify.app/editor/shortcut)
- [Generate Template API](https://nuclei.mintlify.app/editor/api/generate)
- [Scan Template API](https://nuclei.mintlify.app/editor/api/scan)

### FAQ

- [Nuclei FAQ](https://nuclei.mintlify.app/faq/nuclei)
- [Templates FAQ](https://nuclei.mintlify.app/faq/templates)
- [Editor FAQ](https://nuclei.mintlify.app/faq/editor)

## Current authoritative sources

- [Nuclei repository, runtime flags, schema, and syntax reference](https://github.com/projectdiscovery/nuclei)
- [Nuclei v3.11.0 release and JavaScript signing change](https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.0)
- [Current Nuclei documentation](https://docs.projectdiscovery.io/opensource/nuclei/overview)
- [Current template documentation](https://docs.projectdiscovery.io/templates/introduction)
- [Current template structure](https://docs.projectdiscovery.io/templates/structure)
- [Current matchers](https://docs.projectdiscovery.io/templates/reference/matchers)
- [Current extractors](https://docs.projectdiscovery.io/templates/reference/extractors)
- [Current template signing](https://docs.projectdiscovery.io/templates/reference/template-signing)
- [Current Nuclei templates repository](https://github.com/projectdiscovery/nuclei-templates)
- [Official template creation guide](https://github.com/projectdiscovery/nuclei-templates/blob/main/TEMPLATE-CREATION-GUIDE.md)
- [Official template review guide](https://github.com/projectdiscovery/nuclei-templates/blob/main/TEMPLATE-REVIEW-GUIDE.md)
- [Current hosted editor](https://docs.projectdiscovery.io/cloud/editor/overview)
- [Current API introduction](https://docs.projectdiscovery.io/api-reference/introduction)

For a release-pinned schema, use:

```text
https://raw.githubusercontent.com/projectdiscovery/nuclei/<tag-or-commit>/nuclei-jsonschema.json
```

Avoid relying on `dev` for a deployed older binary.

## Known legacy-to-current drift

| Legacy Mintlify material | Current rule |
|---|---|
| `-tu`, `-wu` | Current v3.11.0 uses `-turl`, `-wurl`. |
| `-json` or `-jsonl <file>` | `-j/-jsonl` streams JSONL; use `-je` for JSON file or `-jle` for JSONL file. |
| `-un` engine update | Current flag is `-up`; templates use `-ut`. |
| Standalone `-metrics` | Current metrics use `-stats` plus `-mp`. |
| `-ucd` uncover delay | Current help uses `-ur/-uncover-ratelimit`. |
| Top-level `requests` | Deprecated; use `http`. |
| Top-level `network` | Deprecated; use `tcp`. |
| `cookie-reuse: true` required | Current sessions reuse cookies by default; use `disable-cookie: true` to isolate. |
| Fuzzing only supports query | Current schema supports query, path, header, cookie, body, request, and plural `parts`. |
| `-fuzz` | Deprecated in current help; use `-dast`. |
| `-cloud-upload` | Deprecated in current help; use `-dashboard`. |
| Unsigned custom `javascript:` loads | Starting with v3.11.0, custom JavaScript templates must be signed; pure `flow:` is unaffected. |
| Fixed `~/.config/nuclei` path | Config/cache directories are OS-specific; read `nuclei -version`. |
| Legacy editor API host | Current API base is `https://api.projectdiscovery.io` with `X-API-Key`. |
| Only HTTP/DNS/TCP/file | Current schema also covers headless, SSL, WebSocket, WHOIS, JavaScript, code, Flow, and workflows. |

Also verify defaults. Rate limits, supported input modes, uncover engines, DSL functions, headless actions, Go requirements, and protocol enum values evolve.

## Snapshot provenance

This skill was synthesized on 2026-07-16 from the complete Mintlify index plus current official sources. It was cross-checked locally against:

- Nuclei engine `v3.11.0` (with earlier forward compatibility checks on `v3.7.1`).
- `projectdiscovery/nuclei` commit `57db38350267f0854bd58c633c29d168478a702f`.
- `projectdiscovery/nuclei-templates` commit `7d66fa06cc0a5ad85f7bf35f18cf8ee9218fa9a5`.

Those versions are provenance, not a compatibility ceiling. Re-run the live inspection workflow for future engines.
