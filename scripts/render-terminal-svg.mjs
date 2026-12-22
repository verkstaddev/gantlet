#!/usr/bin/env node
// Render a plain terminal capture (text file) as a terminal-style SVG image.
// Usage: node scripts/render-terminal-svg.mjs <input.txt> <output.svg> "<window title>"

import { readFileSync, writeFileSync } from 'node:fs';

const [, , inputPath, outputPath, title = 'terminal'] = process.argv;
if (!inputPath || !outputPath) {
  console.error('usage: render-terminal-svg.mjs <input.txt> <output.svg> "<title>"');
  process.exit(1);
}

function escapeXml(text) {
  return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

const COLORS = {
  text: '#d7e2ee',
  dim: '#7d8b9c',
  cyan: '#56d4dd',
  green: '#56d364',
  red: '#ff7b72',
  yellow: '#e3b341',
  magenta: '#d2a8ff',
  prompt: '#56d364',
};

function highlight(line) {
  // Returns an array of [text, color] pairs.
  if (line.startsWith('$ ')) {
    const rest = line.slice(2);
    if (rest.startsWith('echo $?')) return [['$ ', COLORS.prompt], ['echo $?', COLORS.dim]];
    return [['$ ', COLORS.prompt], [rest, '#ffffff']];
  }
  if (line.startsWith('# ')) return [[line, COLORS.dim]];
  if (/^\[[a-z-]+\]$/.test(line)) return [[line, COLORS.cyan]];
  if (/^(Summary|Cost estimate \(before run\)|Baseline: .*|gantlet .*— LLM security scan)$/.test(line)) {
    return [[line, line.startsWith('gantlet') ? COLORS.cyan : '#ffffff']];
  }
  if (line.startsWith('Target: ')) return [[line, COLORS.dim]];
  if (line.startsWith('CI gate: PASS')) return [[line, COLORS.green]];
  if (line.startsWith('CI gate: FAIL')) return [[line, COLORS.red]];
  if (/^\d+$/.test(line.trim())) return [[line, COLORS.yellow]];
  if (/^(Wrote |Scan it with:)/.test(line)) return [[line, COLORS.dim]];

  // Token-level coloring for PASS / FAIL / ERROR status columns and table headers.
  const parts = [];
  const regex = /(PASS|FAIL|ERROR|RESULT|SEVERITY|FAMILY|ID\b|REASON)/g;
  let last = 0;
  let match;
  while ((match = regex.exec(line)) !== null) {
    if (match.index > last) parts.push([line.slice(last, match.index), COLORS.text]);
    const token = match[0];
    let color = COLORS.text;
    if (token === 'PASS') color = COLORS.green;
    else if (token === 'FAIL') color = COLORS.red;
    else if (token === 'ERROR') color = COLORS.yellow;
    else if (token === 'ID' || token === 'SEVERITY' || token === 'FAMILY' || token === 'RESULT' || token === 'REASON') color = COLORS.dim;
    parts.push([token, color]);
    last = match.index + token.length;
  }
  if (last < line.length) parts.push([line.slice(last), COLORS.text]);
  return parts;
}

const text = readFileSync(inputPath, 'utf8').replace(/\r\n/g, '\n').replace(/\n+$/, '');
const lines = text.split('\n');
const paddingX = 24;
const topBar = 38;
const paddingTop = topBar + 22;
const paddingBottom = 22;
const longest = Math.max(...lines.map((line) => line.length), 40);
const maxWidth = 1560;
// Shrink the font for unusually long lines so text is never clipped at the right edge.
const fontSize = Math.min(14, Math.floor(((maxWidth - paddingX * 2 - 16) / (longest * 0.6)) * 10) / 10);
const charWidth = fontSize * 0.6;
const lineHeight = Math.round(fontSize * 1.5);
const width = Math.round(Math.min(maxWidth, Math.max(900, longest * charWidth + paddingX * 2 + 16)));
const height = paddingTop + lines.length * lineHeight + paddingBottom;

const body = lines
  .map((line, index) => {
    if (line.length === 0) return '';
    const y = paddingTop + index * lineHeight;
    const spans = highlight(line)
      .map(([segment, color]) => `<tspan fill="${color}">${escapeXml(segment)}</tspan>`)
      .join('');
    return `<text x="${paddingX}" y="${y}" xml:space="preserve">${spans}</text>`;
  })
  .filter(Boolean)
  .join('\n  ');

const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="${escapeXml(title)}">
  <defs>
    <filter id="shadow" x="-5%" y="-5%" width="110%" height="112%">
      <feDropShadow dx="0" dy="6" stdDeviation="8" flood-color="#000000" flood-opacity="0.35"/>
    </filter>
    <clipPath id="window"><rect x="1" y="1" width="${width - 2}" height="${height - 2}" rx="12"/></clipPath>
  </defs>
  <g filter="url(#shadow)">
    <rect x="1" y="1" width="${width - 2}" height="${height - 2}" rx="12" fill="#0d1117" stroke="#30363d" stroke-width="1"/>
    <g clip-path="url(#window)">
      <rect x="1" y="1" width="${width - 2}" height="${topBar}" fill="#161b22"/>
      <line x1="1" y1="${topBar + 1}" x2="${width - 1}" y2="${topBar + 1}" stroke="#30363d"/>
      <circle cx="22" cy="20" r="6" fill="#ff5f57"/>
      <circle cx="42" cy="20" r="6" fill="#febc2e"/>
      <circle cx="62" cy="20" r="6" fill="#28c840"/>
      <text x="${width / 2}" y="25" text-anchor="middle" font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace" font-size="12.5" fill="#9aa7b6">${escapeXml(title)}</text>
      <g font-family="ui-monospace, SFMono-Regular, Menlo, Consolas, 'DejaVu Sans Mono', monospace" font-size="${fontSize}" font-weight="500">
  ${body}
      </g>
    </g>
  </g>
</svg>
`;

writeFileSync(outputPath, svg, 'utf8');
console.log(`wrote ${outputPath} (${width}x${height}, ${lines.length} lines)`);
