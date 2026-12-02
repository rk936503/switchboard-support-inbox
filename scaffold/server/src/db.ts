import { MongoClient, type Db } from 'mongodb';
import { config } from './config.js';

let client: MongoClient | undefined;
let connecting: Promise<Db> | undefined;

// Connects on first use. Call from anywhere: const db = await getDb();
export async function getDb(): Promise<Db> {
  if (!connecting) {
    client = new MongoClient(config.mongoUrl, { serverSelectionTimeoutMS: 5000 });
    connecting = client.connect().then(() => client!.db()).catch((error: unknown) => {
      client = undefined;
      connecting = undefined;
      throw error;
    });
  }
  return connecting;
}

export async function ensureIndexes(): Promise<void> {
  const db = await getDb();
  await Promise.all([
    db.collection('messages').createIndex({ workspace: 1, messageId: 1 }, { unique: true }),
    db.collection('outbound').createIndex({ workspace: 1, clientRef: 1 }, { unique: true }),
    db.collection('outbound').createIndex({ status: 1, availableAt: 1, leaseUntil: 1 }),
    db.collection('conversations').createIndex({ workspace: 1, contact: 1 }, { unique: true }),
  ]);
}
