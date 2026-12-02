import { createHmac, timingSafeEqual } from 'node:crypto';
import type { Db } from 'mongodb';
import { config } from './config.js';
import { appendWorkspaceEvent } from './workspace-events.js';

export type PigeonEvent = {
  id?: string;
  type: string;
  workspace: string;
  occurred_at?: string;
  data?: Record<string, unknown>;
};

type StoredPigeonEvent = { _id: string; workspace: string; event: PigeonEvent; state: 'pending' | 'processed'; receivedAt: Date; processedAt?: Date };

export function verifyPigeonSignature(raw: Buffer, header: string | undefined, now = Date.now()): boolean {
  if (!header) return false;
  const match = /^t=(\d+),v1=([a-f\d]{64})$/i.exec(header);
  if (!match) return false;
  const timestamp = Number(match[1]);
  if (!Number.isSafeInteger(timestamp) || now / 1000 - timestamp > 300) return false;
  const expected = createHmac('sha256', config.pigeon.webhookSecret)
    .update(`${match[1]}.`).update(raw).digest();
  const supplied = Buffer.from(match[2], 'hex');
  return supplied.length === expected.length && timingSafeEqual(supplied, expected);
}

export function parsePigeonEvent(raw: Buffer): PigeonEvent | null {
  try {
    const event: unknown = JSON.parse(raw.toString('utf8'));
    if (!event || typeof event !== 'object') return null;
    const value = event as Record<string, unknown>;
    if (typeof value.type !== 'string' || typeof value.workspace !== 'string') return null;
    if (value.data !== undefined && (!value.data || typeof value.data !== 'object' || Array.isArray(value.data))) return null;
    return value as PigeonEvent;
  } catch {
    return null;
  }
}

function hasWorkspace(workspace: string): boolean {
  return Object.hasOwn(config.pigeon.apiKeys, workspace);
}

function statusRank(status: string): number {
  return ({ queued: 0, sent: 1, delivered: 2, failed: 2 } as Record<string, number>)[status] ?? -1;
}

/** Persist an event before the webhook is acknowledged, then apply it idempotently. */
export async function storeAndApplyEvent(db: Db, eventId: string, event: PigeonEvent): Promise<void> {
  if (!hasWorkspace(event.workspace)) return;
  const events = db.collection<StoredPigeonEvent>('pigeon_events');
  try {
    await events.insertOne({ _id: eventId, workspace: event.workspace, event, state: 'pending', receivedAt: new Date() });
  } catch (error) {
    if (!isDuplicateKey(error)) throw error;
  }

  const stored = await events.findOne({ _id: eventId });
  if (!stored) throw new Error('Pigeon event was not durably stored');
  if (stored.state === 'processed') return;
  try {
    await applyEvent(db, stored.event, eventId);
    await events.updateOne({ _id: eventId }, { $set: { state: 'processed', processedAt: new Date() } });
  } catch (error) {
    // The event itself is durable, so it is safe to acknowledge and let recovery
    // retry application. This also handles concurrent deliveries of one event.
    console.error('Pigeon event stored pending application', eventId, error);
  }
}

export async function recoverPendingEvents(db: Db): Promise<void> {
  const events = db.collection<StoredPigeonEvent>('pigeon_events');
  const pending = await events.find({ state: 'pending' }).limit(100).toArray();
  for (const record of pending) {
    try {
      await applyEvent(db, record.event, record._id);
      await events.updateOne({ _id: record._id }, { $set: { state: 'processed', processedAt: new Date() } });
    } catch (error) {
      console.error('Could not apply stored Pigeon event', record._id, error);
    }
  }
}

async function applyEvent(db: Db, event: PigeonEvent, eventId: string): Promise<void> {
  const data = event.data ?? {};
  if (event.type === 'message.inbound') {
    const messageId = data.message_id;
    const contact = data.from;
    if (typeof messageId !== 'string' || typeof contact !== 'string') throw new Error('Invalid inbound event');
    const messages = db.collection('messages');
    try {
      await messages.updateOne(
        { workspace: event.workspace, messageId },
        { $setOnInsert: { workspace: event.workspace, contact, messageId, direction: 'inbound', text: typeof data.text === 'string' ? data.text : '', occurredAt: safeDate(event.occurred_at), createdAt: new Date() } },
        { upsert: true },
      );
    } catch (error) {
      if (!isDuplicateKey(error) || !await messages.findOne({ workspace: event.workspace, messageId })) throw error;
    }
    const conversations = db.collection('conversations');
    try {
      await conversations.updateOne(
        { workspace: event.workspace, contact },
        { $setOnInsert: { workspace: event.workspace, contact, assignee: null, closed: false, createdAt: new Date() }, $max: { lastActivityAt: safeDate(event.occurred_at) } },
        { upsert: true },
      );
    } catch (error) {
      if (!isDuplicateKey(error) || !await conversations.findOne({ workspace: event.workspace, contact })) throw error;
    }
    await appendWorkspaceEvent(db, event.workspace, `inbound:${messageId}`, {
      type: 'message.inbound', contact, message_id: messageId,
    });
    return;
  }
  if (event.type === 'message.status') {
    const clientRef = data.client_ref;
    const status = data.status;
    if (typeof clientRef !== 'string' || typeof status !== 'string') return;
    const outbound = db.collection('outbound');
    const existing = await outbound.findOne({ workspace: event.workspace, clientRef });
    if (!existing) return;
    if (statusRank(status) < 0) return;
    if (statusRank(status) > statusRank(String(existing.status))) {
      const updated = await outbound.updateOne({ _id: existing._id }, { $set: { status, updatedAt: new Date() } });
      if (updated.modifiedCount) await appendWorkspaceEvent(db, event.workspace, `status:${eventId}`, {
        type: 'message.status', contact: existing.contact, client_ref: clientRef, status,
      });
    }
  }
}

function safeDate(value: string | undefined): Date {
  const parsed = value ? new Date(value) : new Date();
  return Number.isNaN(parsed.getTime()) ? new Date() : parsed;
}

function isDuplicateKey(error: unknown): boolean {
  return !!error && typeof error === 'object' && 'code' in error && (error as { code: unknown }).code === 11000;
}

export function isKnownWorkspace(workspace: unknown): workspace is string {
  return typeof workspace === 'string' && hasWorkspace(workspace);
}

