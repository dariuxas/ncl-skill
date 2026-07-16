# Workflows, hosted editor, sharing, and API

## Contents

- [Workflow schema](#workflow-schema)
- [Workflow execution semantics](#workflow-execution-semantics)
- [Workflow patterns](#workflow-patterns)
- [Shared state and fan-out](#shared-state-and-fan-out)
- [Workflow validation](#workflow-validation)
- [Hosted template editor](#hosted-template-editor)
- [AI generation](#ai-generation)
- [Sharing](#sharing)
- [Editor shortcuts](#editor-shortcuts)
- [Legacy and current APIs](#legacy-and-current-apis)

## Workflow schema

A workflow is a YAML template with top-level `id`, `info`, and `workflows`:

```yaml
id: product-security-workflow

info:
  name: Product Security Workflow
  author: your-handle
  severity: info

workflows:
  - template: detect.yaml
    subtemplates:
      - template: follow-up.yaml
```

Each node must select one of:

- `template`: one template file or directory.
- `tags`: one or more tags.

Do not set both. Current loader behavior gives `tags` precedence and ignores `template` when both exist. Although the JSON schema does not formally require one, current compilation rejects a node with neither selector.

Optional node fields:

- `subtemplates`: recursive child nodes executed after a parent match.
- `matchers`: named-result branches.

A workflow matcher contains:

- `name`: one name or list of names.
- `condition`: `and` or `or`; current implementation defaults to OR.
- `subtemplates`: recursive child nodes.

Do not put sibling `matchers` and direct `subtemplates` on the same node. Current executor enters matcher-branch mode and bypasses the direct-subtemplate path.

## Workflow execution semantics

### Generic siblings

```yaml
workflows:
  - template: http/technologies/product-a.yaml
  - tags: product-b
```

Root nodes are started in YAML order, but downstream branches execute concurrently within template concurrency controls. Do not rely on strict global sequencing across independent roots.

### Direct match branch

```yaml
workflows:
  - template: detect.yaml
    subtemplates:
      - template: follow-up.yaml
```

After the parent finishes, each direct child is launched once if any parent result matched.

### Named-result branch

```yaml
workflows:
  - template: tech-detect.yaml
    matchers:
      - name: wordpress
        subtemplates:
          - tags: wordpress
      - name:
          - jboss
          - wildfly
        condition: or
        subtemplates:
          - template: http/vulnerabilities/java-appservers/
```

Current executor recognizes matching named matchers and named extractor results. A matcher branch can launch for every matching result event; a detector that emits repeated events can trigger the same child repeatedly.

`condition: and` requires every listed name in the relevant result context; OR succeeds on one. Keep detectors precise and test fan-out.

## Workflow patterns

Use workflows to reduce scan cost and irrelevant traffic:

1. Technology detector → product-specific checks.
2. Version detector → only checks relevant to that version family.
3. Generic parent → directory/tag child on any match.
4. Named matchers → separate product/provider branches.
5. Deep chain → technology → version → vulnerability → follow-up verification.
6. Login/setup template → authenticated child checks through shared cookies/context.

Prefer detector-first branching over a broad tag/directory spray. Inspect current installed paths; old examples may reference moved templates, and one legacy Spring example duplicates a child path.

Filters passed on the CLI apply to selected parent/child templates, not the workflow's own metadata. `-spm/-stop-at-first-match` can break required parent/child logic.

## Shared state and fan-out

Templates within one workflow share a cookie jar and key/value execution context. A named extractor can be interpolated by a child as `{{name}}`.

Extraction shape is execution-path-sensitive in current source:

- Direct-subtemplate path can expose one value as `name`, several as `name0`, `name1`, and also a slice at `name`.
- Matcher branch stores the extracted slice under `name`.

Design an extractor to return one value where possible and test the actual interpolation. Do not assume a scalar in every branch.

Current branch behavior:

- Direct children: once per matched parent completion.
- Matcher children: per matching result event.
- Branches: concurrent and bounded by template concurrency.
- Parent/detector output with children may be intercepted so output focuses on leaf findings.

Large tag/directory children, repeated detector events, and deep branching can expand work multiplicatively. Calculate selected templates and event fan-out.

## Workflow validation

```bash
nuclei -duc -validate -w workflow.yaml
nuclei -duc -u https://authorized-lab.example -w workflow.yaml -vv -debug -svd
```

Depending on the engine, `-validate -t workflow.yaml` may also parse workflow documents, but use runtime help and the workflow flag for clarity.

Treat loader warnings as CI failures. Missing/invalid nested paths can log warnings while other branches compile, leaving an apparently valid but incomplete workflow. Preview relevant selectors and inspect `-vv` output.

Current workflow loaders skip untrusted code templates unless `-code` and signature requirements are satisfied. Nuclei v3.11+ also skips unsigned custom JavaScript subtemplates. Do not suppress these warnings.

## Hosted template editor

The legacy cloud editor offered:

- Monaco/VS-Code-like editing.
- TemplateMan lint/format/validate/optimization.
- One-URL scan and request/response debugger.
- Cloud storage, sharing, and AI generation.

Legacy free limits and feature availability are historical, not current commitments. Use the [current editor documentation](https://docs.projectdiscovery.io/cloud/editor/overview) and `cloud.projectdiscovery.io` for current product behavior.

For editor-created templates:

1. Remove real secrets and customer data.
2. Treat the generated/optimized YAML as an untrusted draft.
3. Review requests, side effects, matchers, extraction, scope changes, and payload expansion.
4. Validate locally with the execution engine version that will run it.
5. Test positive and negative authorized labs.

## AI generation

Official AI guidance is HTTP-focused and works best when the prompt supplies:

- Vulnerability/product context.
- Exact HTTP request or reproduction steps.
- Exact proving response/status/header/body.
- Why that delta proves the condition.
- A safe authorized test target and expected negative control.

Useful prompt form:

```text
Create a Nuclei HTTP template for [product/condition].
Request: [method, path, headers, body with secrets replaced].
Positive proof: [specific status/header/body or randomized correlation].
Negative proof: [patched response].
Use non-destructive behavior and strong AND matchers.
```

Do not send live cookies, tokens, proprietary responses, or confidential template logic to a hosted generator without permission. Review AI output for fabricated endpoints, weak generic matchers, unsafe payloads, wrong severity, and stale syntax.

## Sharing

Public official templates can have stable public URLs. User-created template sharing requires authentication and returns a unique unlisted link.

Treat an unlisted template link as a bearer secret:

- Anyone with the URL can access it.
- Making the template private revokes the current link.
- Sharing again generates a new identifier.
- Never embed credentials or customer-sensitive details in a shared template.
- Do not place share URLs in public issues/logs.

## Editor shortcuts

Legacy/current documented shortcuts:

| Action | macOS | Windows/Linux |
|---|---|---|
| Save | Cmd+S | Ctrl+S |
| Duplicate public template | Cmd+D | Ctrl+D |
| Execute/scan | Cmd+Shift+Space | Ctrl+Shift+Space |
| Share link | Alt+Shift+Space | Alt+Shift+Space |
| Search own templates | Cmd+K | Ctrl+K |
| Copy selected template | Cmd+Shift+C | Ctrl+Shift+C |
| Toggle sidebar | Cmd+B | Ctrl+B |
| Toggle debug panel | Cmd+Shift+M | Ctrl+Shift+M |

## Legacy and current APIs

### Legacy editor endpoints

The requested pages document historical endpoints:

```text
POST https://templates-api.nuclei.sh/v1/template/user/generate
{"prompt":"...","model":"..."}

POST https://templates-api.nuclei.sh/v1/template/user/scan
{"target":"...","template_base64":"..."}
```

Those pages omit authentication, response schemas, error models, and reliable status behavior. Do not infer that the endpoints are anonymous or current. Base64 is encoding, not confidentiality.

### Current ProjectDiscovery API

Current documentation uses:

```text
https://api.projectdiscovery.io
X-API-Key: <secret>
X-Team-Id: <optional-team-context>
```

Current AI generation is documented at `POST /v1/template/ai`, with required `prompt` and options such as retest, autosave control, and images. Current scan creation uses `POST /v1/scans` with targets/assets/templates/private template contents and scan configuration; it is not the old one-shot base64 call.

Before calling an API:

- Read the current endpoint schema and status model.
- Never print/store API keys.
- Scope scan targets and exclusions to authorized assets.
- Review inline private templates and retention implications.
- Set conservative scan configuration.
- Do not send a remote mutation merely because the user asked for an API example.

Sources: [legacy workflows](https://nuclei.mintlify.app/template-guide/workflows), [current workflow overview](https://docs.projectdiscovery.io/templates/workflows/overview), [current workflow examples](https://docs.projectdiscovery.io/templates/workflows/examples), [current editor](https://docs.projectdiscovery.io/cloud/editor/overview), and [current API](https://docs.projectdiscovery.io/api-reference/introduction).
