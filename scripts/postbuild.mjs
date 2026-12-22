import { chmodSync, readFileSync, writeFileSync } from 'node:fs';

const cli = new URL('../dist/cli.js', import.meta.url);
let text = readFileSync(cli, 'utf8');
if (!text.startsWith('#!/usr/bin/env node')) {
  text = '#!/usr/bin/env node\n' + text;
  writeFileSync(cli, text);
}
chmodSync(cli, 0o755);
