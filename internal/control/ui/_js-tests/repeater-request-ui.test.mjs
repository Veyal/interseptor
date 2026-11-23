import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

const source = (path) => readFile(new URL(path, import.meta.url), 'utf8');

test('Repeater request UI is wired to per-tab options and send payload', async () => {
  const tools = await source('../js/tools.js');
  const ui = await source('../js/repeater-request-ui.js');
  const html = await source('../index.html');
  assert.match(tools, /wireRepeaterRequestUI\(/);
  assert.match(tools, /options:t\.options\|\|defaultRepeaterOptions\(\)/);
  assert.match(tools, /repeaterSendOptionsPayload\(t\.options/);
  assert.match(tools, /repeaterSendOptionsPayload\(t\.options/);
  assert.match(ui, /\/api\/authz/);
  assert.match(ui, /toggleGetPost\(/);
  for (const id of ['repOptionsBtn', 'repOptionsPopover', 'repToggleMethod']) assert.match(html, new RegExp(`id="${id}"`));
});
