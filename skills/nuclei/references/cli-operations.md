# Nuclei CLI operations

## Contents

- [Inspect and install](#inspect-and-install)
- [Inputs and scan shape](#inputs-and-scan-shape)
- [Template selection](#template-selection)
- [Configuration and authentication](#configuration-and-authentication)
- [Rate, strategy, and reliability](#rate-strategy-and-reliability)
- [Special capabilities](#special-capabilities)
- [Output, reporting, and metrics](#output-reporting-and-metrics)
- [Debugging and verification](#debugging-and-verification)
- [Templates, updates, and trust](#templates-updates-and-trust)
- [CI/CD pattern](#cicd-pattern)
- [Operational safety checklist](#operational-safety-checklist)

Always prefer the installed `nuclei -h` for exact aliases/defaults. Examples below reflect Nuclei v3.11.0.

## Inspect and install

Official installation options include:

```bash
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
brew install nuclei
docker pull projectdiscovery/nuclei:latest
```

Current source builds require the Go version stated by the current repository; do not freeze an old requirement. Prebuilt archives are published on the official GitHub Releases page. The official repository also contains a Helm chart.

Verify the actual environment:

```bash
nuclei -version       # engine plus OS-specific config/cache directories
nuclei -h             # exact current CLI
nuclei -hc            # health diagnostics
nuclei -tv            # installed template version
nuclei -ldf           # current DSL function signatures
nuclei -lha           # current headless action list
```

Do not move binaries, install packages, or alter system paths without permission.

## Inputs and scan shape

### Direct and file input

```bash
nuclei -u https://authorized.example
nuclei -l targets.txt
```

Input controls:

- `-u/-target`: direct URL, host, IP, CIDR, or supported target value.
- `-l/-list`: file input.
- `-targets-inline`: multiline targets embedded in a template profile; keep profile scope visible and reviewable.
- `-eh/-exclude-hosts`: exclude IPs, CIDRs, or hostnames.
- `-resume`: resume/save state; clustering is disabled.
- `-sa`: scan all IPs returned for a name. This expands scope and must be intentional.
- `-iv`: IP version selection.
- `-no-stdin`: refuse implicit piped input.
- `-nh`: disable httpx probing of non-URL input.
- `-irt`: streamed-input read timeout.

### Structured input

`-im` currently accepts `list`, `burp`, `jsonl`, `yaml`, `openapi`, and `swagger`. Useful related flags:

- `-ro`: generate only required fields from structured API input.
- `-sfv`: skip format validation; use only for a understood parser mismatch.
- `-vtt`, `-vfp`: current YAML variable-templating controls; inspect runtime help before use.

Imported HTTP traffic is especially useful for DAST templates because fuzzing mutates the parsed request rather than constructing a new target-specific request.

### Passive mode

`-passive` processes stored HTTP response material rather than sending ordinary active probes. Confirm the exact accepted input format for the installed version. Passive mode is not equivalent to a normal scan with a low rate.

## Template selection

### Explicit selectors

- `-t`: template file or directory.
- `-turl`: remote template URL; treat content as untrusted.
- `-w`: workflow file or directory.
- `-wurl`: remote workflow URL.
- `-id`: template ID; current versions support wildcards.
- `-tags`, `-a`, `-s`, `-pt`: tags, author, severity, protocol type.
- `-tc`: expression over template metadata and characteristics.
- `-nt`, `-ntv`: templates new in a release.
- `-as`: technology-driven automatic selection.
- `-tp`: profile file; `-tpl` lists community profiles.
- `-ai/-prompt`: generate and immediately run an AI-created template. Capture, review, validate, and scope it before any real target; never place secrets in the prompt.
- `-nss`: disable strict syntax. Do not use it for authoring validation or CI.

Different filter categories combine as AND; comma-separated values within one category are alternatives. Preview a broad filter without scanning:

```bash
nuclei -tags cve -severity critical,high -tl
nuclei -tgl
```

Inspect and validate explicit templates:

```bash
nuclei -duc -t template.yaml -td
nuclei -duc -t template.yaml -validate
```

### Exclusions and overrides

- Exclude with `-et`, `-etags`, `-eid`, `-es`, `-ept`, and `-em`.
- `-it` and `-itags` override normal exclusions. Treat them as safety-boundary overrides.
- Do not edit the engine-managed `.nuclei-ignore`; put user choices in a config/profile.
- `dos`, `fuzz`, and selected noisy or weak templates are excluded from normal paths. Never re-enable them implicitly.

Template/workflow filters apply to templates selected by a workflow, not to the workflow's own metadata.

## Configuration and authentication

### Configuration

Find the effective config directory with `nuclei -version`; it is OS-specific. Use `-config project.yaml` for a scan-specific configuration. Common keys mirror flags, for example:

```yaml
header:
  - "User-Agent: authorized-security-scan"
templates:
  - http/exposures/
tags: exposure
severity: high,critical
exclude-tags: dos,fuzz
rate-limit: 10
bulk-size: 5
concurrency: 5
```

General controls include:

- Redirects: `-fr`, `-fhr`, `-mr`, `-dr`. Prefer same-host redirects.
- Headers/variables: `-H`, `-V`, and opt-in `-ev` for environment variables.
- DNS/TLS/network: `-r`, `-sr`, `-fh2`, `-sni`, `-i`, `-sip`, `-dka`.
- `-tlsi`: experimental randomized ClientHello/TLS fingerprinting; record it because it changes observed behavior.
- Client TLS: `-cc`, `-ck`, `-ca`.
- Response bounds: `-rsr`, `-rss`.
- `-at`: override payload attack type globally; recalculate request cardinality before using it.
- `-sml`: show matching lines for file-template extractors; treat extracted local content as sensitive.
- Clustering: `-dc` disables it.
- Network boundary: `-lna` blocks local/private network connections.
- Local files: `-lfa` expands payload/source-file access and must be deliberate.
- `-reset` deletes configuration, data, and templates. Never run it without explicit destructive-action approval.
- Experimental `-hae` exposes an HTTP API. The Nuclei repository warns that service-mode deployment adds security risk.

### Secret files

Prefer domain-scoped secret files over global credentials:

```bash
nuclei -l targets.txt -sf secrets.yaml
```

Current static secret types include Basic auth, bearer token, query, header, and cookie. Scope with either `domains` or `domains-regex`, never both. Avoid `.*`; only one matched secret applies, with domain matches preferred. `skip-secret-file: true` opts a request out.

Dynamic auth can execute a login template, extract session state, and turn it into a scoped cookie/header/query secret. Test this against an authorized account and avoid lockouts.

`-ps/-prefetch-secrets` resolves secret providers/authentication work before the main scan. It can create login traffic, lockout risk, or secret-provider calls; keep it scoped, rate-safe, and visible in the plan.

Secret-bearing scans require extra care:

- Never commit or echo a real secret file.
- `-debug`, `-dreq`, proxies, trace logs, saved responses, raw JSON, and reports can expose credentials.
- Use `-rd` to redact named keys and `-or` to omit raw request/response data.
- Do not follow cross-host redirects with reusable credentials.

## Rate, strategy, and reliability

Key controls:

| Dimension | Current flag |
|---|---|
| Global request rate | `-rl`, interval `-rld` |
| Per-host rate mode | `-per-host-rate-limit` |
| Hosts per template | `-bs` |
| Parallel templates | `-c` |
| Payload concurrency | `-pc` |
| Headless hosts/templates | `-hbs`, `-headc` |
| JavaScript runtimes | `-jsc` |
| Probe concurrency | `-prc` |
| Template loading | `-tlc` |
| Timeout/retry | `-timeout`, `-retries` |
| Host-error cutoff | `-mhe`, `-te`, `-nmhe` |

Normally the global rate limiter wins over concurrency settings. With `-per-host-rate-limit`, the global limit becomes unlimited and rate limiting applies per host, so aggregate RPS can grow with host count. Start low and tune one dimension at a time from error/RPS/RAM measurements.

Scan strategies:

- `template-spray`: iterate templates over hosts; commonly useful for smaller target sets.
- `host-spray`: work through more templates per host; commonly useful for very large target sets.
- `auto`: implementation-defined/current default behavior; do not assume timeless heuristics.
- `-stream`: process input without full sorting/preprocessing; lowers startup/memory but changes ordering and some preprocessing behavior.
- `-preflight-portscan`: resolve names and perform TCP port scans before templates, adding traffic and potentially contacting extra ports. Use only when that discovery is explicitly authorized.

`-project`/`-project-path` can avoid duplicate requests. `-spm` stops at first match but may break multi-request or workflow logic; use only after verifying dependencies.

## Special capabilities

Current opt-ins:

- `-headless`: browser templates.
- `-code`: signed external-code templates.
- Custom `javascript:` templates have no separate enable flag, but Nuclei v3.11+ requires them to be signed before loading.
- `-file`: local file templates.
- `-dast`: fuzzing/DAST templates; legacy `-fuzz` is deprecated.
- `-esc`: self-contained templates.
- `-egm`: global matchers.
- `-lfa`: local payload/source access beyond normal boundaries.

Additional DAST controls include mutation type/mode overrides (`-ft`, `-fm`), fuzz-point display (`-dfp`), aggression (`-fa`), `-fuzz-param-frequency`, scope (`-cs`), and out-of-scope (`-cos`). Never use CLI overrides without calculating how they change request cardinality.

Live DAST server mode uses `-dts`, optional report `-dtr`, token `-dtst`, and listen address `-dtsa` (currently `localhost:9055` by default). Keep it loopback-only unless an authenticated listener was explicitly approved, protect the token, restrict which traffic can reach it, and treat reports as sensitive captured traffic.

Interactsh controls include server/token, cache, eviction, polling, cooldown, and `-ni` to disable OAST. Default public servers are external services; use an approved self-hosted server for sensitive data.

### Uncover discovery

`-uc` enables third-party asset discovery with `-uq` queries, `-ue` engines, `-uf` returned fields, `-ul` result limit, and `-ur` rate control. Queries, API credentials, and organization identifiers can leave the environment; returned assets are discovery leads, not proof of authorization. Intersect results with approved scope before scanning.

## Output, reporting, and metrics

### Output formats

- `-o`: plain output file.
- `-j/-jsonl`: JSONL on stdout.
- `-je`: JSON export file.
- `-jle`: JSONL export file.
- `-me`: Markdown directory.
- `-se`: SARIF file.
- `-pe`: PDF file.
- `-sresp`, `-srd`: saved request/response material.
- `-rdb`: persistent reporting database/deduplication state.
- `-rc`: reporting configuration for supported integrations.
- `-or`: omit raw traffic.
- `-ot`: omit encoded template.
- `-rd`: redact named query/header/body keys.
- `-irr/-include-rr`: deprecated compatibility alias; make retention explicit with current `-or/-omit-raw` behavior.
- `-silent`, `-nc`, `-nm`, `-ts`, `-ms`: display controls.

Prefer JSONL for streaming/CI. Decide retention and sensitivity before enabling raw traffic. A typical conservative file-output shape is:

```bash
nuclei ... -jle results.jsonl -or -ot
```

### Statistics and metrics

Use `-stats`, optional `-sj`, interval `-si`, and `-mp` for the metrics port. Experimental `-hps` adds HTTP-status capture. The old standalone `-metrics` flag is not current. Avoid exposing the metrics listener beyond an approved interface.

### Honeypot heuristics

`-hpd` detects possible honeypots from match concentration, `-hpt` sets the distinct-template threshold, and `-shp` suppresses flagged-host output. This is heuristic analysis: retain enough evidence to audit the decision and never suppress findings automatically in a high-assurance workflow.

### Dashboard/cloud

Current flags cover authentication, team/scan IDs, scan names, dashboard upload/view, and result upload. Inspect `nuclei -h`; do not upload local findings or target data without permission. Legacy `-cloud-upload` is deprecated in favor of dashboard controls.

## Debugging and verification

- `-debug`: all request/response traffic.
- `-dreq`, `-dresp`: one direction only.
- `-p`: HTTP/SOCKS5 proxy; `-pi` also proxies internal requests.
- `-v`, `-vv`: verbose/template load visibility.
- `-svd`, `-vdl`: variable context dump and truncation.
- `-tlog`, `-elog`: trace/error logs.
- `-hm`, `-profile-mem`, `-ep`: hang/memory/pprof diagnostics.
- `-ldf`, `-lha`: discover current template-language features.

Validate a reported result by rerunning one exact template on one exact authorized target, inspecting the matcher evidence, and manually confirming the claimed condition. Redact secrets before sharing logs.

## Templates, updates, and trust

- `-ut`: update templates.
- `-ud`: custom template update directory.
- `-up`: update the engine.
- `-duc`: disable automatic update checks; useful for deterministic/offline validation.
- Public template releases may lag the repository default branch.
- Custom templates can be sourced from configured GitHub, GitLab, S3, and Azure locations; use least-privilege tokens and the documented environment variables for the installed release.

Template signing protects integrity and signer identity:

- Official templates are signed by ProjectDiscovery.
- Code templates must be signed and also require `-code`.
- Custom JavaScript templates must be signed on Nuclei v3.11+; unsigned JavaScript is skipped even without `-dut`. Pure Flow does not trigger this rule.
- `-dut` rejects unsigned or signature-mismatched templates generally.
- Every edit invalidates a digest. Review source and referenced files, then intentionally re-sign your own template.
- Do not remove another signer's digest or suppress signature warnings automatically.
- Payload files are not necessarily covered by the code-template digest; review them separately.

## CI/CD pattern

1. Pin the Nuclei engine and template release or record both versions.
2. Validate custom templates strictly in a separate step.
3. Preview the selected template set.
4. Scan only approved test/staging targets with a profile that sets exclusions, rates, timeouts, and output redaction.
5. Export JSONL or SARIF as a protected artifact.
6. Gate on a documented severity/verified-finding policy; do not fail on untriaged weak matches blindly.
7. Persist reporting state when deduplication is required.
8. Protect secret files and raw traffic as sensitive CI artifacts.

## Operational safety checklist

- Confirm ownership/authorization and exact scope.
- Preview broad selectors with `-tl`.
- Exclude out-of-scope hosts and DAST URLs.
- Treat Uncover results and preflight-portscan discoveries as unapproved until intersected with explicit scope.
- Begin with explicit templates and low limits.
- Keep `dos`, `fuzz`, code, JavaScript, headless, file, self-contained, global-matcher, and local-file capabilities reviewed and opt-in where flags apply.
- Review third-party and AI-generated templates before loading them.
- Scope secrets; avoid cross-host redirects and raw logs.
- Set a stop condition for errors, load, unexpected side effects, or scope drift.
- Treat a match as a triage input until manually confirmed.

Sources: [current repository](https://github.com/projectdiscovery/nuclei), [installation](https://docs.projectdiscovery.io/opensource/nuclei/install), [running](https://docs.projectdiscovery.io/opensource/nuclei/running), [authenticated scans](https://docs.projectdiscovery.io/opensource/nuclei/authenticated-scans), and the [legacy running page](https://nuclei.mintlify.app/getting-started/running).
