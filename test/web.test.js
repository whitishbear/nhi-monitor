import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createApp } from '../src/web/server.js';
import { setup } from './helpers.js';

test('dashboard answers on localhost only, and never through the tunnel', async () => {
  const { cfg, db } = setup();
  const server = createApp({ cfg, db }).listen(0, '127.0.0.1');
  await new Promise((r) => server.once('listening', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    assert.equal((await fetch(`${base}/`)).status, 200);
    assert.equal((await fetch(`${base}/findings`)).status, 200);
    assert.equal((await fetch(`${base}/`, { headers: { 'cf-connecting-ip': '198.51.100.23' } })).status, 403);
    assert.equal((await fetch(`${base}/healthz`, { headers: { 'cf-connecting-ip': '198.51.100.23' } })).status, 200);
  } finally {
    server.close();
  }
});
