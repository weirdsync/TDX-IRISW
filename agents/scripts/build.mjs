import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const outfile = path.resolve(root, '..', 'irisw', 'assets', 'irisw-agent.js');

await build({
  absWorkingDir: root,
  entryPoints: ['src/main.js'],
  bundle: true,
  format: 'iife',
  platform: 'browser',
  target: 'es2020',
  outfile,
  legalComments: 'none',
  logLevel: 'info'
});

const bytes = fs.statSync(outfile).size;
console.log(`agent bundle: ${path.relative(path.resolve(root, '..'), outfile)} (${bytes} bytes)`);
