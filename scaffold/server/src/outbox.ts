import { randomUUID } from 'node:crypto';
import type { Db } from 'mongodb';
import { config } from './config.js';
import { getRedis } from './redis.js';

const leaseMs = 30_000;
const retryBaseMs = 1_000;
let running = false;

export type ReplyInput = { workspace: string; contact: string; text: string; clientRef: string };
type OutboundJob = ReplyInput & {
  _id: string;
  status: 'queued' | 'sending' | 'sent' | 'delivered' | 'failed';
  attempts: number;
  accepted?: boolean;
  availableAt?: Date;
  leaseUntil?: Date;
  providerMessageId?: string | null;
  failure?: string;
  createdAt: Date;
  updatedAt?: Date;
};

export async function enqueueReply(db: Db, input: ReplyInput): Promise<void> {
  await ensureConversation(db, input.workspace, input.contact);
  try {
    await db.collection<OutboundJob>('outbound').insertOne({
      _id: randomUUID(), ...input, status: 'queued', attempts: 0, availableAt: new Date(), createdAt: new Date(),
    });
  } catch (error) {
    if (!isDuplicateKey(error)) throw error;
  }
}

export async function ensureConversation(db: Db, workspace: string, contact: string): Promise<void> {
  try {
    await db.collection('conversations').updateOne(
      { workspace, contact },
      { $setOnInsert: { workspace, contact, assignee: null, closed: false, createdAt: new Date() }, $max: { lastActivityAt: new Date() } },
      { upsert: true },
    );
  } catch (error) {
    if (!isDuplicateKey(error) || !await db.collection('conversations').findOne({ workspace, contact })) throw error;
  }
}

export function startOutboxWorker(db: Db): void {
  if (running) return;
  running = true;
  void workerLoop(db);
}

async function workerLoop(db: Db): Promise<void> {
  while (running) {
    try {
      const now = new Date();
      const result = await db.collection<OutboundJob>('outbound').findOneAndUpdate(
        { $or: [
          { status: 'queued', accepted: { $ne: true }, availableAt: { $lte: now } },
          { status: 'sending', leaseUntil: { $lte: now } },
        ] },
        { $set: { status: 'sending', leaseUntil: new Date(Date.now() + leaseMs) }, $inc: { attempts: 1 } },
        { sort: { availableAt: 1, createdAt: 1 }, returnDocument: 'after' },
      );
      const job = result;
      if (!job) { await delay(300); continue; }
      const waitMs = await takeWorkspaceToken(String(job.workspace));
      if (waitMs > 0) {
        await defer(db, job, waitMs, 'workspace send rate limit');
        continue;
      }
      await deliver(db, job);
    } catch (error) {
      console.error('Outbound worker iteration failed', error);
      await delay(500);
    }
  }
}

async function deliver(db: Db, job: OutboundJob): Promise<void> {
  const outbound = db.collection<OutboundJob>('outbound');
  const workspace = String(job.workspace);
  const key = config.pigeon.apiKeys[workspace];
  if (!key) {
    await outbound.updateOne({ _id: job._id }, { $set: { status: 'failed', failure: 'unknown workspace', updatedAt: new Date() }, $unset: { leaseUntil: '' } });
    return;
  }
  try {
    const response = await fetch(`${config.pigeon.url}/v1/messages`, {
      method: 'POST',
      headers: { authorization: `Bearer ${key}`, 'content-type': 'application/json', 'idempotency-key': String(job.clientRef) },
      body: JSON.stringify({ to: job.contact, text: job.text, client_ref: job.clientRef }),
    });
    if (response.ok) {
      const body = await response.json().catch(() => ({})) as Record<string, unknown>;
      await outbound.updateOne({ _id: job._id, status: 'sending' }, {
        $set: { status: 'queued', accepted: true, providerMessageId: typeof body.id === 'string' ? body.id : null, updatedAt: new Date() },
        $unset: { leaseUntil: '', failure: '', availableAt: '' },
      });
      return;
    }
    if (response.status === 429 || response.status >= 500) {
      const seconds = Number(response.headers.get('retry-after'));
      const waitMs = response.status === 429 && Number.isFinite(seconds) && seconds > 0
        ? seconds * 1000 : Math.min(60_000, retryBaseMs * 2 ** Math.min(Number(job.attempts) - 1, 6));
      if (response.status === 429) await setWorkspaceCooldown(workspace, waitMs);
      await defer(db, job, waitMs, `provider ${response.status}`);
      return;
    }
    await outbound.updateOne({ _id: job._id, status: 'sending' }, {
      $set: { status: 'failed', failure: `provider ${response.status}`, updatedAt: new Date() }, $unset: { leaseUntil: '' },
    });
  } catch (error) {
    await defer(db, job, Math.min(60_000, retryBaseMs * 2 ** Math.min(Number(job.attempts) - 1, 6)), String(error));
  }
}

async function defer(db: Db, job: OutboundJob, waitMs: number, reason: string): Promise<void> {
  await db.collection<OutboundJob>('outbound').updateOne({ _id: job._id, status: 'sending' }, {
    $set: { status: 'queued', availableAt: new Date(Date.now() + waitMs), failure: reason, updatedAt: new Date() }, $unset: { leaseUntil: '' },
  });
}

// Shared conservative token bucket plus provider cooldown, across all copies.
// Redis TIME keeps the rate decision independent of app-host clock skew.
async function takeWorkspaceToken(workspace: string): Promise<number> {
  const script = `
    local cooldown = redis.call('PTTL', KEYS[2])
    if cooldown > 0 then return cooldown end
    local tm = redis.call('TIME')
    local now = tonumber(tm[1]) * 1000 + math.floor(tonumber(tm[2]) / 1000)
    local values = redis.call('HMGET', KEYS[1], 'tokens', 'updatedAt')
    local tokens = tonumber(values[1]) or 6
    local updatedAt = tonumber(values[2]) or now
    tokens = math.min(6, tokens + math.max(0, now - updatedAt) * 3 / 1000)
    local wait = 0
    if tokens >= 1 then tokens = tokens - 1 else wait = math.ceil((1 - tokens) * 1000 / 3) end
    redis.call('HSET', KEYS[1], 'tokens', tokens, 'updatedAt', now)
    redis.call('PEXPIRE', KEYS[1], 10000)
    return wait
  `;
  const result: unknown = await getRedis().eval(script, 2,
    `switchboard:pigeon:bucket:${workspace}`,
    `switchboard:pigeon:cooldown:${workspace}`,
  );
  const waitMs = Number(result);
  if (!Number.isFinite(waitMs) || waitMs < 0) throw new Error('Invalid workspace rate-limit response');
  return waitMs;
}

async function setWorkspaceCooldown(workspace: string, waitMs: number): Promise<void> {
  await getRedis().set(`switchboard:pigeon:cooldown:${workspace}`, '1', 'PX', waitMs + 250);
}

function isDuplicateKey(error: unknown): boolean {
  return !!error && typeof error === 'object' && 'code' in error && (error as { code: unknown }).code === 11000;
}
function delay(ms: number): Promise<void> { return new Promise((resolve) => setTimeout(resolve, ms)); }
