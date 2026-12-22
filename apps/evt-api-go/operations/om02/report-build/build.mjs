import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import mjml from 'mjml';
const [major, minor] = process.versions.node.split('.').map(Number);
if (major !== 24 || minor < 15) throw new Error('Report compilation requires the accepted Node 24.15+ toolchain');
const here = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(path.join(here, 'insights.mjml'), 'utf8');
const result = await mjml(source, { validationLevel: 'strict', fonts: {}, minify: false });
if (result.errors.length) throw new Error('MJML validation failed');
if (/<script\b|<link\b|url\(\s*https?:|<img\b|@import/i.test(result.html)) throw new Error('External resources are not permitted');
const target = path.join(here, '../lambda/insights.html');
if (process.argv.includes('--check')) {
  if (fs.readFileSync(target, 'utf8') !== result.html) throw new Error('Compiled email differs from accepted MJML source');
} else fs.writeFileSync(target, result.html);
console.log('MJML strict validation and offline-asset checks passed');
