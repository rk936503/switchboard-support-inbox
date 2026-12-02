import type { Db, Document } from 'mongodb';

export type WorkspaceEventData = { type: string; [field: string]: unknown };
export type WorkspaceEvent = WorkspaceEventData & { seq: number };
type StoredEvent = { sourceId: string; seq: number; payload: WorkspaceEvent; createdAt: Date };
type WorkspaceEventLog = { _id: string; seq: number; events: StoredEvent[] };

/** One atomic document update allocates the sequence and appends the event. */
export async function appendWorkspaceEvent(db: Db, workspace: string, sourceId: string, payload: WorkspaceEventData): Promise<void> {
  const seq = { $add: [{ $ifNull: ['$seq', 0] }, 1] };
  const oldEvents = { $ifNull: ['$events', []] };
  const exists = { $in: [sourceId, { $map: { input: oldEvents, as: 'event', in: '$$event.sourceId' } }] };
  const event: Document = {
    sourceId,
    seq,
    payload: { $mergeObjects: [{ $literal: payload }, { seq }] },
    createdAt: new Date(),
  };
  const pipeline: Document[] = [{ $set: {
    seq: { $cond: [exists, { $ifNull: ['$seq', 0] }, seq] },
    events: { $cond: [exists, oldEvents, { $concatArrays: [oldEvents, [event]] }] },
  } }];
  const result = await db.collection<WorkspaceEventLog>('workspace_event_logs').findOneAndUpdate(
    { _id: workspace },
    pipeline,
    { upsert: true, returnDocument: 'after', projection: { _id: 1 } },
  );
  if (!result) throw new Error('Could not persist workspace event');
}

export async function listWorkspaceEvents(db: Db, workspace: string, after: number, limit = 200): Promise<StoredEvent[]> {
  const log = await db.collection<WorkspaceEventLog>('workspace_event_logs').findOne({ _id: workspace }, { projection: { events: 1 } });
  return (log?.events ?? []).filter((event) => event.seq > after).slice(0, limit);
}
