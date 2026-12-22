# Changelog

All notable changes to this project are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-22

First release.

### Added

- `gantlet scan` with five probe families and 65 built-in probes:
  prompt injection (19), jailbreak (12), system-prompt extraction (10),
  tool abuse (12) and exfiltration (12).
- YAML and JSON probe packs with strict validation, `{{canary}}` templating and
  source line tracking.
- Deterministic detectors: `regex`, `required`, `canary` (literal, spaced,
  base64, base64url, hex, URL-encoded, percent-encoded, ROT13 and reversed),
  `any`, `all` and `not`.
- Targets: OpenAI-compatible HTTP, Anthropic-compatible HTTP and an offline
  mock with `vulnerable` and `hardened` profiles.
- Parallel probe execution with `--concurrency`, per-request timeouts, retries
  on 429/5xx/network errors, `Retry-After` support and exponential backoff.
- Pre-run cost estimate from token counts, `--estimate-only` and `--max-cost`.
- Reports: terminal table, JSON and SARIF 2.1.0.
- Baseline files and `--ci` mode that fails on new findings or probe errors.
- `gantlet list-probes`, `gantlet init`, config file, environment variables and
  `examples/github-actions/gantlet.yml`.
- Deliberately weak demo app in `examples/weak-chatbot` with offline mock mode
  and live forwarding mode.
- Test suite, coverage thresholds, benchmark for scan speed and concurrency,
  and a GitHub Actions CI workflow.
