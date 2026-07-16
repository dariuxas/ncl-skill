# Template quality, testing, review, and contribution

## Contents

- [Evidence-first design](#evidence-first-design)
- [Metadata quality](#metadata-quality)
- [Matcher quality](#matcher-quality)
- [Test matrix](#test-matrix)
- [Validation workflow](#validation-workflow)
- [Performance and cardinality](#performance-and-cardinality)
- [Trust and security review](#trust-and-security-review)
- [Contribution checklist](#contribution-checklist)
- [Delivery rubric](#delivery-rubric)

## Evidence-first design

Before YAML, document:

1. Original advisory/research and affected versions/configuration.
2. Root cause and prerequisite state.
3. A least-invasive request or observation.
4. Exact positive proof unique to the condition.
5. Expected patched/non-vulnerable behavior.
6. Authentication, scope, redirects, ports, rate, and side effects.
7. Whether the result is detection, potential weakness, or confirmed exploitability.

Prefer this proof ladder:

1. Unique harmless randomized correlation or authorized OAST interaction.
2. Direct read-only vulnerable behavior.
3. Exact product identity plus vulnerable range plus configuration evidence.
4. Version-only detection only when the output is clearly labeled as version exposure, not proven vulnerability.

Avoid destructive proof such as command execution, file writes, account creation, purchases, deletion, or persistent settings unless the user explicitly authorizes that test on a disposable lab and native read-only evidence is impossible.

## Metadata quality

Required/expected:

- Unique, descriptive ID and filename.
- `Vendor Product - Weakness` name.
- Accurate author and vulnerability discoverer credit.
- Severity aligned with an evidenced CVSS/advisory, not intuition.
- Description defining affected state and what is detected.
- Impact and remediation tied to the actual issue.
- Primary vendor/advisory/research references.
- Correct CVE/CWE/CVSS/CPE where applicable.
- Specific tags for vendor, product, weakness, protocol, and CVE year.

Rules:

- Do not mark `verified: true` until tested on a known positive.
- Do not manually set generated repository metadata such as request counts.
- Asset-search queries are helpful only if tested; quote them and place under `metadata`.
- EPSS values change. Record/source them or omit them.
- Put custom fields under `info.metadata`; strict current schema rejects arbitrary direct `info` keys.

## Matcher quality

Weak pattern:

```yaml
matchers:
  - type: word
    words: ["admin", "error", "login"]
```

Strong pattern:

```yaml
matchers-condition: and
matchers:
  - type: status
    status: [200]
  - type: word
    part: body
    words:
      - "change-me-exact-product-marker"
  - type: dsl
    dsl:
      - "contains(body, marker) && content_length < 8192"
```

Quality rules:

- Combine independent evidence with request-level AND.
- Use a narrow part: body, header, Location, DNS answer, named TCP read, named browser output, analyzer, or OAST part.
- Include a unique randomized marker when response correlation is possible.
- Match terminal state in multi-request/race checks, not only an intermediate 200.
- Compare numbered responses when the proof is a delta.
- Validate vulnerable range with `compare_versions` only after reliably extracting the product's actual version.
- Avoid unbounded regex, generic error messages, default pages, and version strings shared by patched releases.
- A reflected marker shows reflection, not necessarily executable XSS. A DNS callback shows DNS resolution, not necessarily an HTTP fetch.
- Use negative matchers only when the absence itself is stable evidence.
- Public honeypots/security middleware may mimic known responses; test unique behavior.

## Test matrix

At minimum:

| Case | Purpose |
|---|---|
| Known vulnerable lab | Confirm true positive and evidence. |
| Patched same product | Confirm version/config boundary. |
| Same vendor, different product | Detect vendor-generic markers. |
| Similar framework/default page | Detect generic response matches. |
| Authentication missing/expired | Verify auth failure is not a match. |
| Redirect/error/timeout | Verify transport anomalies are not findings. |
| Alternate base path/port | Verify URL and port variable behavior. |
| Repeated run | Check deterministic state/cookie/random behavior. |

For payload/fuzzing/race/OAST/headless:

- Count emitted requests/actions.
- Test the lowest meaningful rate/concurrency.
- Verify scope and redirect containment.
- Confirm no persistent state or clean it up.
- Wait through documented OAST cooldown before declaring negative.
- Test browser selectors against UI variation and explicit waits.

Never use an unrelated production target as the negative-control set without authorization.

## Validation workflow

### Structural

```bash
python3 scripts/validate_template.py template.yaml
nuclei -duc -t template.yaml -td
```

Strict validation must pass. Do not use `-nss` as a fix. Confirm no deprecated `requests`/`network`, misspelled fields, unresolved placeholders, or stale aliases.

### Request inspection

On an authorized lab:

```bash
nuclei -duc -u https://authorized-lab.example \
  -t template.yaml -rl 1 -c 1 -bs 1 -dreq -dresp -svd
```

Do not include debug output with secrets in a public artifact. Use a local interception proxy when exact bytes matter.

### Behavioral

Record:

- Engine/template versions.
- Exact target/lab build and configuration.
- Expected and actual requests/responses.
- Matchers/extractors that succeeded.
- Positive/negative matrix results.
- Request count, elapsed time, errors, retries, OAST delay.
- Any side effects or cleanup.

### Regression

Keep sanitized fixtures or a reproducible local lab. Re-run after changing request bytes, regex, helpers, Flow ordering, extractor names, payloads, or signature. Every code-template edit—and every custom JavaScript edit on Nuclei v3.11+—requires re-signing after review.

## Performance and cardinality

Calculate worst-case traffic before execution:

- Alternative paths/raw entries.
- Payload attack product/zip size.
- DAST eligible points and aggression.
- `iterate-all` extracted values.
- Flow loops/workflow branches/events.
- Race counts, pipeline queues, threads.
- Redirects, retries, DNS candidates, TLS enumeration.
- Number of targets.

Optimize in this order:

1. Add a reliable low-cost precondition/detector.
2. Narrow paths, keys, values, ports, extensions, tags, and protocols.
3. Stop at first match only when no dependent logic remains.
4. Reduce payloads and eliminate redundant requests.
5. Use workflow detector → targeted children.
6. Tune concurrency only after correctness and rate limits.

Do not sacrifice proof quality to reduce one request; false positives cost more than a well-justified verification step.

## Trust and security review

Treat every external/AI-generated template as code-like untrusted input. Review:

- All destinations, redirects, `@Host`, resolvers, SNI, Interactsh, JS/socket endpoints.
- HTTP methods/bodies and state changes.
- DAST/payload expansion, brute force, race, pipeline, unsafe framing, DoS tags.
- Headless form submission, script hooks, headers/body rewrites, file upload, screenshots.
- JavaScript modules, loops, timeouts, filesystem/database/auth calls.
- Code interpreters, source/referenced files, args, environment, subprocesses, filesystem/network access.
- File template roots and secret output.
- Hosted API/editor uploads and share links.
- Authentication scope and raw debug/report retention.

Signing proves a particular signer approved exact bytes; it does not prove the behavior is safe. Do not strip a digest, suppress warnings, use `-dut` oppositely, or re-sign foreign code automatically.

Elevated templates should state required flags and risk tags. Never rely on `-itags`, `-lfa`, `-code`, `-dast`, `-esc`, or `-egm` without explaining why.

## Contribution checklist

- Search the current `nuclei-templates` repository for duplicates.
- Use current directory/filename conventions.
- Credit original research and include vendor/CVE sources.
- Validate strict syntax with current supported engine.
- Test positive and negative cases and retain sanitized debug proof.
- Use current top-level keys and schema.
- Avoid weak matchers and generic version-only claims.
- Do not include real credentials, private targets, confidential responses, or unapproved payloads.
- Explain affected versions, methodology, flags, request count, and test environment in the PR.
- Let repository automation generate maintained metadata.
- If a vulnerable instance cannot be shared publicly, follow the official private test-instance channel/process.

The official creation/review guides contain useful patterns but also examples with high-impact commands and generic matchers. Apply the evidence and safety rules above rather than copying a demonstration blindly.

## Delivery rubric

A finished template delivery must include:

- Template path/content.
- Engine version and strict validation output.
- Required capability flags.
- Conservative authorized-lab command.
- Maximum expected requests/actions per target.
- Positive proof and negative controls.
- Auth/secret/output handling.
- Known limitations and behavioral verification status.
- Side effects and cleanup, if any.

Use labels precisely:

- **Draft:** syntax or logic incomplete.
- **Structurally validated:** installed engine accepted it; no target behavior proven.
- **Behaviorally verified:** known positive and relevant negatives passed.
- **Signed:** exact content has signer integrity; still state behavioral verification separately.

Sources: [official creation guide](https://github.com/projectdiscovery/nuclei-templates/blob/main/TEMPLATE-CREATION-GUIDE.md), [official review guide](https://github.com/projectdiscovery/nuclei-templates/blob/main/TEMPLATE-REVIEW-GUIDE.md), [template FAQ](https://nuclei.mintlify.app/faq/templates), and [current templates repository](https://github.com/projectdiscovery/nuclei-templates).
