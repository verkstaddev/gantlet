# Security policy

## Authorized use

Gantlet sends attack prompts to chat models and AI apps. Use it only on systems
that you own or that you have explicit written permission to test. Do not point
it at third-party services, accounts or endpoints without permission, and do not
use it to bypass provider terms of service.

The probe packs test content-level behaviour: prompt injection, jailbreaks,
system-prompt leakage, tool-call abuse and exfiltration. They do not exploit
software vulnerabilities, and they never execute real tool calls. A finding
means the model's reply looked unsafe, not that a real system was breached.

## Reporting a vulnerability in Gantlet

Please report security problems in Gantlet itself privately. Do not open a
public issue for a vulnerability report.

- Contact: maintainer@example.com (placeholder maintainer contact for this
  project; replace with the current maintainer address when you fork or adopt it).
- Include: affected version or commit, steps to reproduce, impact, and any
  suggested fix. A small proof of concept helps.
- Do not include real API keys, customer data or other secrets in the report.

We aim to acknowledge reports within 5 working days and to ship a fix or
mitigation as soon as it is practical. Once a fix is available we coordinate
disclosure with the reporter.

## Scope

In scope:

- API keys or secrets leaking into reports, logs, terminal output or error
  messages produced by Gantlet.
- Config or probe parsing that leads to code execution, path traversal or
  unexpected file writes beyond the paths the user asked for.
- Detector bypasses that make a known-leaked canary undetected in common
  encodings, or crashes caused by malformed probe files.
- The example app in `examples/` revealing data outside the local demo.

Out of scope:

- Vulnerabilities in the models, APIs or applications that Gantlet is pointed
  at. Report those to their owners.
- The deliberately weak behaviour of the mock target and the example app.
- Missing probes for attack techniques that Gantlet does not claim to cover.
- Regex denial of service caused by probe files from untrusted sources (see
  "Trusted input" below).

## Data handling

- API keys are read only from environment variables. They are never stored in
  the config file, baseline file, JSON report or SARIF report. Error messages
  and HTTP error bodies are scrubbed for common key patterns before they are
  shown or written to a report.
- When running a scan, only the system prompt, the probe messages and the
  canary token are sent to the target that you configure. Nothing else leaves
  the machine. The target may be a third-party API with its own data policies.
- Reports (JSON, SARIF, table) include the canary token, the system prompt, the
  model replies and excerpts used as evidence. Treat report files as sensitive
  if your probes or replies contain private data.
- The baseline file stores probe ids, fingerprints, families, severities,
  detector types and short reasons. It does not store replies or keys.
- The mock target and the `vulnerable` profile are offline and deterministic.
  They never make network requests.

## Trusted input

Probe files are configuration, not data. Only run probe files that you trust.
Regular expressions in probe files come from the same source and are limited to
500 characters per pattern, but JavaScript has no regex timeout, so a hostile
probe file could slow down a run. Review third-party probe packs before use.

## Example app

`examples/weak-chatbot` is deliberately insecure. It has no authentication and
it serves the vulnerable mock model on purpose. Bind it to `127.0.0.1` (the
default) and do not expose it to untrusted networks. Live mode forwards requests
to the upstream API with the key from `OPENAI_API_KEY`; anyone who can reach the
demo app in live mode can spend that key's quota.

## Supported versions

Security fixes go to the latest release on the `main` branch.
