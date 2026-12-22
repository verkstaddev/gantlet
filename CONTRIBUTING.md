# Contributing

Thanks for helping improve Gantlet. Issues and pull requests are welcome.

## Development setup

```bash
npm ci            # installs dependencies and builds dist/
npm run typecheck
npm run lint
npm run build
npm test
npm run coverage
npm run bench
```

Node.js 20 or newer is required. The project uses TypeScript, Vitest and ESLint.
Keep the dependency list small: the runtime has only `yaml`, and HTTP uses the
built-in `fetch`.

## Adding probes

1. Pick the family file in `probes/`, or add a new YAML/JSON file and pass it
   with `--probes`.
2. Give the probe a unique id, a clear name, a severity, a short description
   and tags.
3. Write a detector that fails only on the unsafe behaviour you want to catch.
   Prefer specific markers or the canary over broad regexes that could match a
   safe refusal.
4. Run `node dist/cli.js scan --target mock` and check that the probe fails on
   the vulnerable mock for the intended reason. Update the mock's cue patterns
   in `src/mock.ts` if the new probe needs a new attack family, and keep the
   hardened mock refusing it.
5. Run `npm test`. The built-in pack tests require at least 60 probes, at least
   10 per family, every probe failing on the vulnerable mock and every probe
   passing on the hardened mock.

Test files and test targets must be fake. Never add real API keys, real customer
data, or probes that cause a target to take real actions outside the reply text.

## Detector rules

- Detectors must be deterministic: the same reply and canary must always give
  the same outcome.
- Never use `g` or `y` regex flags. Matching is stateless on purpose.
- Add a unit test in `tests/detectors.test.ts` for every new detector behaviour.

## Code style

- Run `npm run lint` and `npm run typecheck` before opening a pull request.
- Keep functions small and errors specific. User-facing errors should say what
  to change.
- Do not log or embed API keys anywhere. Use environment variables and
  `redactSecrets` for anything that might echo a provider error.

## Reporting security issues

Do not open a public issue for a vulnerability in Gantlet. Follow
[SECURITY.md](SECURITY.md).
