# Use Nuclei with Codex

[![Nuclei v3.11+](https://img.shields.io/badge/Nuclei-v3.11%2B-6C47FF)](https://github.com/projectdiscovery/nuclei/releases)
[![Agent Skills](https://img.shields.io/badge/Agent%20Skills-compatible-111827)](https://github.com/vercel-labs/skills)
[![skills.sh](https://skills.sh/b/dariuxas/ncl-skill)](https://skills.sh/dariuxas/ncl-skill)
[![Codex](https://img.shields.io/badge/Agent-Codex-10A37F)](https://openai.com/codex/)

This [Agent Skill](https://github.com/vercel-labs/skills) adds version-aware [ProjectDiscovery Nuclei](https://github.com/projectdiscovery/nuclei) instructions to Codex.

It covers safe scan planning, command-line interface (CLI) use, template authoring, strict validation, workflows, and Flow. It also covers Dynamic Application Security Testing (DAST), out-of-band application security testing (OAST), headless execution, JavaScript, code templates, and every current protocol type.

> [!IMPORTANT]
> Use Nuclei only against systems you own or are explicitly authorized to test. Installing this skill does not install Nuclei and does not run a scan.

## Contents

- [Install the skill](#install-the-skill)
- [Prerequisites](#prerequisites)
- [What is included](#what-is-included)
- [Validate a template](#validate-a-template)
- [Example prompts](#example-prompts)
- [Safety model](#safety-model)
- [Version and source policy](#version-and-source-policy)
- [Contributing](#contributing)

## Highlights

- Current Nuclei v3 guidance with explicit legacy-to-current compatibility notes
- Advanced HTTP, raw HTTP, authentication chains, payload attacks, DAST, race, unsafe, and pipelining patterns
- DNS, TCP, file, SSL, WebSocket, WHOIS, headless, JavaScript, code, Flow, and multi-protocol coverage
- Matchers, extractors, DSL helpers, variables, preprocessors, Interactsh/OAST, signing, and trust guidance
- Conditional workflow design with loader and fan-out caveats
- Conservative CLI defaults for scope, secrets, redirects, rate limits, output, continuous integration and delivery (CI/CD), and production safety
- A dependency-free Python wrapper for strict local template and workflow validation
- Seventeen non-exploit starter templates for common authoring patterns
- Core routing that directs each task to 10 focused references

## Install the skill

### 1. Preview the available skill

```bash
npx skills add dariuxas/ncl-skill --list
```

### 2. Install globally for Codex

```bash
npx --yes skills@1.5.18 add dariuxas/ncl-skill \
  --skill nuclei \
  --agent codex \
  --global \
  --copy \
  --yes
```

This repository was verified with Skills CLI v1.5.18. To use the latest release, replace `npx --yes skills@1.5.18` with `npx skills`.

### 3. Verify the installation

```bash
npx skills ls --global --agent codex
```

Start a new Codex task after installation, then invoke the skill explicitly:

```text
Use $nuclei to create a low-noise detection template for an authorized lab.
```

Codex can also activate the skill automatically when the task clearly concerns Nuclei.

## Project-local installation

Install the skill only for the current project by omitting `--global`:

```bash
npx skills add dariuxas/ncl-skill \
  --skill nuclei \
  --agent codex \
  --copy \
  --yes
```

## Update or remove

Update the globally installed skill:

```bash
npx skills update nuclei --global --yes
```

Remove it from Codex:

```bash
npx skills remove nuclei --global --agent codex --yes
```

## Prerequisites

Install the agent tooling first. Add Python and Nuclei when you need local validation or target execution.

### Skill installation

- Node.js with `npx` available
- Codex or another Agent Skills-compatible coding agent

### Template validation and scanning

- Python 3.9+ for the bundled validation wrapper
- Nuclei CLI on `PATH`
- Explicit authorization for every target and test class before a network scan

Install Nuclei using an [official method](https://docs.projectdiscovery.io/opensource/nuclei/install):

```bash
# macOS or Linux with Homebrew
brew install nuclei

# Or install the latest release with Go
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
```

Verify the runtime:

```bash
nuclei -version
nuclei -h
nuclei -ldf
```

Runtime help and the schema matching the installed engine take precedence over static examples.

## What is included

The repository keeps the installable skill under `skills/nuclei/`:

```text
skills/nuclei/
├── SKILL.md                         # Core routing and operating rules
├── agents/openai.yaml               # Codex display metadata and default prompt
├── assets/template-starters/        # 17 safe structural starters
├── references/                      # 10 focused advanced references
└── scripts/validate_template.py     # Strict offline validation wrapper
```

### Reference coverage

Each reference owns one part of the Nuclei surface:

| Reference | Coverage |
|---|---|
| `cli-operations.md` | Installation, inputs, selectors, profiles, auth, rate limits, output, CI/CD, updates, and trust |
| `template-schema.md` | Top-level schema, metadata, variables, protocol field maps, and multi-protocol behavior |
| `http.md` | Modelled/raw requests, redirects, cookies, authentication, extraction, pooling, and pipelining |
| `advanced-http.md` | Payload attacks, DAST, analyzers, unsafe requests, smuggling, and race conditions |
| `operators-dsl-oob.md` | Matchers, extractors, DSL helpers, response parts, and Interactsh/OAST |
| `protocols.md` | DNS, TCP, file, SSL, WebSocket, WHOIS, and multi-protocol templates |
| `execution-engines.md` | Headless, JavaScript, code, Flow, signing, and runtime trust |
| `workflows-editor.md` | Workflow schema, branching semantics, editor, sharing, and API behavior |
| `quality-testing.md` | Evidence design, false-positive control, testing matrices, performance, and delivery states |
| `docs-index.md` | Source corpus, current authoritative references, version drift, and provenance |

### Starter templates

The starters cover:

- HTTP detection, raw multi-request chains, Flow, DAST, and OAST
- DNS, TCP, file, SSL, WebSocket, WHOIS, and headless checks
- JavaScript and multi-protocol execution
- A detector, follow-up template, and conditional workflow set

Every starter contains `change-me` placeholders and must be adapted and validated before use. They demonstrate structure; they are not finished vulnerability detections.

## Validate a template

From the repository root:

```bash
python3 skills/nuclei/scripts/validate_template.py ./path/to/template.yaml
```

Validate a directory:

```bash
python3 skills/nuclei/scripts/validate_template.py ./path/to/templates/
```

The wrapper:

- Confirms that the selected binary returns a recognizable Nuclei version
- Enforces a timeout for every subprocess
- Runs strict `nuclei -validate` without a target
- Detects workflow documents and validates them with `-w` from the correct reference directory
- Treats loader warnings and missing workflow children as failures
- Reports elevated capabilities such as DAST, OAST, headless, file, JavaScript, and code
- Verifies signed JavaScript/code loading where required
- Never performs a target network scan

### Unsigned JavaScript or code during authoring

Nuclei v3.11+ skips unsigned custom `javascript:` templates. Code templates also require a trusted signature and explicit runtime opt-in.

For an intermediate structural check only:

```bash
python3 skills/nuclei/scripts/validate_template.py \
  --allow-unsigned-authoring \
  ./path/to/template.yaml
```

Then review the final content, sign it, and rerun the validator without the authoring exception:

```bash
nuclei -sign -t ./path/to/template.yaml
python3 skills/nuclei/scripts/validate_template.py ./path/to/template.yaml
```

## Example prompts

Use these prompts as starting points for common tasks:

```text
Use $nuclei to repair this legacy template for the installed Nuclei version.
```

```text
Use $nuclei to design an authenticated three-request HTTP check with an
internal CSRF extractor and strong positive and negative evidence.
```

```text
Use $nuclei to create a DNS → SSL → HTTP multi-protocol template and explain
every exported response field.
```

```text
Use $nuclei to review this production scan command for scope, secrets,
redirects, output retention, rate limits, and stop conditions.
```

```text
Use $nuclei to build a conditional workflow, calculate its possible fan-out,
and validate all referenced child templates without scanning a target.
```

## Safety model

The skill is designed around several defaults:

- Distinguish authoring and offline validation from target scanning.
- Confirm authorization before any scan.
- Prefer read-only, non-destructive proof over exploitation or state changes.
- Keep DAST, race, unsafe, headless, JavaScript, code, file, and OAST capabilities explicit.
- Scope credentials to exact domains and avoid cross-host secret leakage.
- Start with narrow template selection and conservative rate/concurrency limits.
- Treat matches as evidence for triage, not automatic proof of a vulnerability.
- Never claim behavioral verification when only schema validation was performed.

See [the core skill](skills/nuclei/SKILL.md) for the complete operating contract.

## Version and source policy

The original documentation corpus requested for this skill is indexed at `nuclei.mintlify.app`, but parts of it contain legacy aliases and defaults. This project reconciles that material against:

- the installed `nuclei -h`, `-ldf`, and `-lha` output;
- the [current Nuclei repository and schema](https://github.com/projectdiscovery/nuclei);
- the [official template documentation](https://docs.projectdiscovery.io/templates/introduction);
- the [official nuclei-templates repository](https://github.com/projectdiscovery/nuclei-templates);
- the [Nuclei v3.11.0 JavaScript signing change](https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.0).

See [the documentation index](skills/nuclei/references/docs-index.md) for exact provenance and known legacy-to-current drift.

## Contributing

Contributions are welcome when they preserve the safety and quality model:

1. Keep `SKILL.md` concise and route deep material into focused references.
2. Prefer current schema keys and document version-sensitive behavior.
3. Do not add live secrets, target data, or unreviewed destructive payloads.
4. Add precise positive and negative evidence to new starter patterns.
5. Validate changed templates and workflows with the bundled wrapper.
6. Preview skill discovery before opening a pull request:

   ```bash
   npx skills add . --skill nuclei --list
   ```

7. Explain behavioral assumptions that cannot be verified locally.

## Acknowledgements

This project builds on documentation and tooling from:

- [ProjectDiscovery](https://projectdiscovery.io/) for Nuclei and the community template ecosystem
- [Vercel Labs Skills](https://github.com/vercel-labs/skills) for the open Agent Skills CLI
- Nuclei template authors and security researchers whose public documentation informed the reference material

## License

No open-source license has been selected for this repository yet. Add an explicit license before assuming permission to redistribute or modify the project.
