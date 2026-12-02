import express, { type Request, type Response } from 'express';
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { config } from './config.js';
import { ensureIndexes, getDb } from './db.js';
import { getRedis } from './redis.js';
import { beginLogin, finishLogin, hasWorkspace, loadSession } from './auth.js';
import { isKnownWorkspace, parsePigeonEvent, recoverPendingEvents, storeAndApplyEvent, verifyPigeonSignature } from './pigeon.js';
import { enqueueReply, ensureConversation, startOutboxWorker } from './outbox.js';
import { appendWorkspaceEvent } from './workspace-events.js';
import { attachWorkspaceWebSockets } from './websocket.js';
import type { Document } from 'mongodb';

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

app.get('/auth/login', async (_req, res) => {
  try { await beginLogin(res); }
  catch (error) { console.error('OIDC login setup failed', error); res.status(502).send('Sign in is temporarily unavailable.'); }
});

app.get('/auth/callback', async (req, res) => {
  try { await finishLogin(req, res); }
  catch (error) { console.error('OIDC callback failed', error); res.status(401).send('Sign in could not be verified.'); }
});

app.use('/api', (req, res, next) => {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  const origin = req.header('origin');
  if (!origin) return res.sendStatus(403);
  try {
    if (new URL(origin).origin !== new URL(config.webOrigin).origin) return res.sendStatus(403);
  } catch { return res.sendStatus(403); }
  return next();
});

app.get('/api/me', async (req, res) => {
  try {
    const user = await loadSession(req);
    if (!user) return res.sendStatus(401);
    return res.json({ sub: user.sub, workspaces: user.workspaces });
  } catch (error) { console.error('Could not read session', error); return res.sendStatus(503); }
});

app.get('/api/conversations', async (req, res) => {
  try {
    const user = await loadSession(req);
    if (!user) return res.sendStatus(401);
    const workspace = req.query.workspace;
    if (typeof workspace !== 'string' || !workspace) return res.status(400).json({ error: 'workspace is required' });
    if (!hasWorkspace(user, workspace)) return res.sendStatus(403);

    const rawLimit = req.query.limit;
    const limit = rawLimit === undefined ? 50 : Number(rawLimit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) return res.status(400).json({ error: 'limit must be from 1 to 100' });
    const pipeline: Document[] = [
      { $match: { workspace } },
      { $addFields: { _activityAt: { $ifNull: ['$lastActivityAt', '$createdAt'] } } },
    ];
    let cursor: { activityAt: Date; contact: string } | undefined;
    if (req.query.cursor !== undefined) {
      if (typeof req.query.cursor !== 'string' || req.query.cursor.length > 1024) return res.status(400).json({ error: 'invalid cursor' });
      try {
        const decoded = JSON.parse(Buffer.from(req.query.cursor, 'base64url').toString('utf8')) as { activityAt?: unknown; contact?: unknown };
        const activityAt = typeof decoded.activityAt === 'string' ? new Date(decoded.activityAt) : new Date(NaN);
        if (Number.isNaN(activityAt.getTime()) || typeof decoded.contact !== 'string') throw new Error('invalid cursor');
        cursor = { activityAt, contact: decoded.contact };
      } catch { return res.status(400).json({ error: 'invalid cursor' }); }
      pipeline.push({ $match: { $or: [
        { _activityAt: { $lt: cursor.activityAt } },
        { _activityAt: cursor.activityAt, contact: { $lt: cursor.contact } },
      ] } });
    }
    pipeline.push({ $sort: { _activityAt: -1, contact: -1 } }, { $limit: limit + 1 }, { $project: { _activityAt: 0 } });
    const rows = await (await getDb()).collection('conversations').aggregate(pipeline).toArray();
    const hasMore = rows.length > limit;
    const items = rows.slice(0, limit);
    const last = items.at(-1);
    const nextCursor = hasMore && last ? Buffer.from(JSON.stringify({
      activityAt: (last.lastActivityAt ?? last.createdAt).toISOString(), contact: last.contact,
    })).toString('base64url') : null;
    return res.json({ items, nextCursor });
  } catch (error) { console.error('Could not list conversations', error); return res.sendStatus(503); }
});

function graderOnly(req: Request, res: Response, next: express.NextFunction): void {
  if (req.header('x-grader-token') !== config.graderToken) { res.sendStatus(401); return; }
  next();
}

app.post('/__grader/reset', graderOnly, async (_req, res) => {
  try {
    const db = await getDb();
    await Promise.all([
      ...['pigeon_events', 'messages', 'outbound', 'conversations', 'workspace_event_logs'].map((name) => db.collection(name).deleteMany({})),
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
    await ensureConversation(db, workspace, contact);
    const result = await conversations.updateOne({ workspace, contact, $or: [{ assignee: null }, { assignee: agent }] }, { $set: { assignee: agent, updatedAt: new Date() } });
    if (result.modifiedCount) {
      await appendWorkspaceEvent(db, workspace, `assignment:${randomUUID()}`, { type: 'conversation.assigned', contact, assignee: agent });
      return res.sendStatus(200);
    }
    if (await conversations.findOne({ workspace, contact, assignee: agent })) return res.sendStatus(200);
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
    attachWorkspaceWebSockets(server);
    server.listen(config.port, () => { ready = true; console.log(`server on port ${config.port}`); });
    setInterval(() => { void recoverPendingEvents(db); }, 1000).unref();
  } catch (error) {
    console.error('Server startup failed', error);
    process.exitCode = 1;
  }
})();
