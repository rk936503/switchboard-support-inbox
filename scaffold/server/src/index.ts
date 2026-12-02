import express, { type Request, type Response } from 'express';
import { createServer } from 'node:http';
import { config } from './config.js';
import { ensureIndexes, getDb } from './db.js';
import { getRedis } from './redis.js';
import { isKnownWorkspace, parsePigeonEvent, recoverPendingEvents, storeAndApplyEvent, verifyPigeonSignature } from './pigeon.js';
import { enqueueReply, startOutboxWorker } from './outbox.js';

const app = express();
let ready = false;

app.get('/healthz', (_req, res) => {
  if (!ready) return res.status(503).json({ ok: false });
  return res.json({ ok: true });
});

app.post('/webhooks/pigeon', express.raw({ type: '*/*', limit: '1mb' }), async (req, res) => {
  const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
  if (!verifyPigeonSignature(raw, req.header('x-pigeon-signature'))) return res.sendStatus(401);
  const event = parsePigeonEvent(raw);
  if (!event) return res.sendStatus(400);
  if (!isKnownWorkspace(event.workspace)) return res.sendStatus(204);
  const eventId = req.header('x-pigeon-event-id') || event.id;
  if (!eventId || eventId.length > 256) return res.sendStatus(400);
  try {
    await storeAndApplyEvent(await getDb(), eventId, event);
    return res.sendStatus(204);
  } catch (error) {
    console.error('Could not safely store Pigeon webhook', error);
    return res.sendStatus(503);
  }
});

app.use(express.json({ limit: '1mb' }));

function graderOnly(req: Request, res: Response, next: express.NextFunction): void {
  if (req.header('x-grader-token') !== config.graderToken) { res.sendStatus(401); return; }
  next();
}

app.post('/__grader/reset', graderOnly, async (_req, res) => {
  try {
    const db = await getDb();
    await Promise.all([
      ...['pigeon_events', 'messages', 'outbound', 'conversations'].map((name) => db.collection(name).deleteMany({})),
      getRedis().flushdb(),
    ]);
    return res.sendStatus(200);
  } catch (error) { console.error('Grader reset failed', error); return res.sendStatus(500); }
});

app.get('/__grader/snapshot', graderOnly, async (_req, res) => {
  try {
    const db = await getDb();
    const workspaces: Record<string, { contacts: Record<string, { inbound: string[]; assignee: string | null }>; outbound: Record<string, string> }> = {};
    for (const workspace of Object.keys(config.pigeon.apiKeys)) workspaces[workspace] = { contacts: {}, outbound: {} };
    const [conversations, messages, outbound] = await Promise.all([
      db.collection('conversations').find({}).toArray(),
      db.collection('messages').find({ direction: 'inbound' }).sort({ occurredAt: 1, createdAt: 1 }).toArray(),
      db.collection('outbound').find({}).toArray(),
    ]);
    for (const conversation of conversations) {
      if (!workspaces[conversation.workspace]) continue;
      workspaces[conversation.workspace].contacts[conversation.contact] = { inbound: [], assignee: conversation.assignee ?? null };
    }
    for (const message of messages) {
      if (!workspaces[message.workspace]) continue;
      const contact = workspaces[message.workspace].contacts[message.contact] ??= { inbound: [], assignee: null };
      contact.inbound.push(message.messageId);
    }
    for (const item of outbound) {
      if (workspaces[item.workspace]) workspaces[item.workspace].outbound[item.clientRef] = String(item.status);
    }
    return res.json({ workspaces });
  } catch (error) { console.error('Grader snapshot failed', error); return res.sendStatus(500); }
});

app.post('/__grader/reply', graderOnly, async (req, res) => {
  const { workspace, contact, text, client_ref: clientRef } = req.body ?? {};
  if (!isKnownWorkspace(workspace)) return res.status(400).json({ error: 'unknown workspace' });
  if (typeof contact !== 'string' || !contact || typeof text !== 'string' || !text || typeof clientRef !== 'string' || !clientRef) {
    return res.status(400).json({ error: 'workspace, contact, text, and client_ref are required' });
  }
  try {
    await enqueueReply(await getDb(), { workspace, contact, text, clientRef });
    return res.sendStatus(202);
  } catch (error) { console.error('Could not queue reply', error); return res.sendStatus(500); }
});

app.post('/__grader/claim', graderOnly, async (req, res) => {
  const { workspace, contact, agent } = req.body ?? {};
  if (!isKnownWorkspace(workspace)) return res.status(400).json({ error: 'unknown workspace' });
  if (typeof contact !== 'string' || !contact || typeof agent !== 'string' || !agent) return res.status(400).json({ error: 'contact and agent are required' });
  try {
    const db = await getDb();
    const conversations = db.collection('conversations');
    await conversations.updateOne({ workspace, contact }, { $setOnInsert: { workspace, contact, assignee: null, closed: false, createdAt: new Date() } }, { upsert: true });
    const result = await conversations.updateOne({ workspace, contact, $or: [{ assignee: null }, { assignee: agent }] }, { $set: { assignee: agent, updatedAt: new Date() } });
    if (result.modifiedCount || await conversations.findOne({ workspace, contact, assignee: agent })) return res.sendStatus(200);
    return res.sendStatus(409);
  } catch (error) { console.error('Could not claim conversation', error); return res.sendStatus(500); }
});

app.use((error: unknown, _req: Request, res: Response, _next: express.NextFunction) => {
  if (error && typeof error === 'object' && 'type' in error && (error as { type?: string }).type === 'entity.too.large') return res.sendStatus(413);
  console.error('Unhandled request error', error);
  return res.sendStatus(500);
});

const server = createServer(app);
void (async () => {
  try {
    const db = await getDb();
    await ensureIndexes();
    await recoverPendingEvents(db);
    startOutboxWorker(db);
    server.listen(config.port, () => { ready = true; console.log(`server on port ${config.port}`); });
    setInterval(() => { void recoverPendingEvents(db); }, 1000).unref();
  } catch (error) {
    console.error('Server startup failed', error);
    process.exitCode = 1;
  }
})();
