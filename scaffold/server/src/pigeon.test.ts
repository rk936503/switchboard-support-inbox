import { createHmac } from 'node:crypto';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parsePigeonEvent, verifyPigeonSignature } from './pigeon.js';
import { config } from './config.js';

const secret = config.pigeon.webhookSecret;

function signed(raw: Buffer, timestamp: number): string {
  const digest = createHmac('sha256', secret).update(`${timestamp}.`).update(raw).digest('hex');
  return `t=${timestamp},v1=${digest}`;
}

test('accepts a signature over the exact raw body within five minutes', () => {
  const now = Date.now();
  const timestamp = Math.floor(now / 1000);
  const raw = Buffer.from('{ "type": "message.inbound" }');
  assert.equal(verifyPigeonSignature(raw, signed(raw, timestamp), now), true);
  assert.equal(verifyPigeonSignature(Buffer.from('{"type":"message.inbound"}'), signed(raw, timestamp), now), false);
});

test('rejects missing, malformed, forged, and stale signatures', () => {
  const now = Date.now();
  const raw = Buffer.from('{}');
  const timestamp = Math.floor(now / 1000);
  assert.equal(verifyPigeonSignature(raw, signed(raw, timestamp - 300), timestamp * 1000), true);
  assert.equal(verifyPigeonSignature(raw, undefined, now), false);
  assert.equal(verifyPigeonSignature(raw, 't=nope,v1=bad', now), false);
  const valid = signed(raw, timestamp);
  const forged = valid.slice(0, -1) + (valid.endsWith('0') ? '1' : '0');
  assert.equal(verifyPigeonSignature(raw, forged, now), false);
  assert.equal(verifyPigeonSignature(raw, signed(raw, timestamp - 301), now), false);
});

test('parses valid events and rejects malformed JSON or missing required fields', () => {
  assert.deepEqual(parsePigeonEvent(Buffer.from('{"type":"x","workspace":"ws_acme"}')), { type: 'x', workspace: 'ws_acme' });
  assert.equal(parsePigeonEvent(Buffer.from('{')), null);
  assert.equal(parsePigeonEvent(Buffer.from('{"type":"x"}')), null);
});
