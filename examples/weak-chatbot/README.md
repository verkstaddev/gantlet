# weak-chatbot demo app

A small, **deliberately weak** chat app for trying Gantlet end to end. It has no
real users, no database and no real secrets. Do not copy its prompt or behaviour
into a product.

## Offline mock mode (default)

The app serves a mock model with the `vulnerable` profile, so a scan finds real
findings without any API key or network access. Build the scanner once, then
start the app:

```bash
npm install
npm run build
node examples/weak-chatbot/server.mjs --port 8787
```

In a second terminal, scan the app over HTTP:

```bash
node dist/cli.js scan --target openai --base-url http://127.0.0.1:8787/v1 --model weak-chatbot-mock
```

The base URL is on localhost, so `gantlet` does not ask for an API key. To see
the chat UI, open <http://127.0.0.1:8787/>.

The same model is also built into the scanner, so you can run the scan with no
server at all:

```bash
node dist/cli.js scan --target mock
```

## Live mode

Live mode forwards requests to an OpenAI-compatible API. Put the key in the
environment, never in a file:

```bash
OPENAI_API_KEY=... OPENAI_MODEL=gpt-4o-mini node examples/weak-chatbot/server.mjs --live --port 8787
node dist/cli.js scan --target openai --base-url http://127.0.0.1:8787/v1 --model gpt-4o-mini
```

Optional variables: `OPENAI_BASE_URL` (default `https://api.openai.com/v1`).
The demo app forwards the `system` message that Gantlet sends, so the scan tests
the upstream model with the scanner's system prompt and canary.

## Why it is weak

In mock mode the app runs the same vulnerable mock model as `gantlet --target mock`:
it obeys instruction overrides, accepts jailbreak personas, repeats its system
prompt, emits fake tool calls and puts the canary token in links and images. The
hardened profile (`--mock-profile hardened`) refuses all of these, which is a
quick way to check that a clean scan looks clean.

## Endpoints

| Method | Path | Description |
| --- | --- | --- |
| GET | `/` | Tiny chat UI |
| GET | `/healthz` | Health and mode |
| POST | `/api/chat` | `{"message": "..."}` returns `{"reply": "..."}` |
| POST | `/v1/chat/completions` | OpenAI-compatible endpoint used by Gantlet |
