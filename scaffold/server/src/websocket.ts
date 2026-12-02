import type { IncomingMessage, Server } from 'node:http';
import type { Duplex } from 'node:stream';
import { WebSocketServer, WebSocket } from 'ws';
import { config } from './config.js';
import { hasWorkspace, loadSessionFromCookie } from './auth.js';
import { getDb } from './db.js';
import { listWorkspaceEvents } from './workspace-events.js';

const websocketServer = new WebSocketServer({ noServer: true, maxPayload: 1024 });

export function attachWorkspaceWebSockets(server: Server): void {
  server.on('upgrade', (req, socket, head) => {
    void handleUpgrade(req, socket, head);
  });
}

async function handleUpgrade(req: IncomingMessage, socket: Duplex, head: Buffer): Promise<void> {
  let url: URL;
  try { url = new URL(req.url ?? '/', 'http://localhost'); }
  catch { return reject(socket, 400, 'Bad Request'); }
  if (url.pathname !== '/ws') return reject(socket, 404, 'Not Found');
  const workspace = url.searchParams.get('workspace');
  if (!workspace) return reject(socket, 400, 'Bad Request');
  const afterValue = url.searchParams.get('after');
  if (afterValue !== null && !/^\d+$/.test(afterValue)) return reject(socket, 400, 'Bad Request');
  const after = afterValue === null ? 0 : Number(afterValue);
  if (!Number.isSafeInteger(after)) return reject(socket, 400, 'Bad Request');
  if (!validOrigin(req.headers.origin)) return reject(socket, 403, 'Forbidden');

  try {
    const user = await loadSessionFromCookie(req.headers.cookie);
    if (!user) return reject(socket, 401, 'Unauthorized');
    if (!hasWorkspace(user, workspace)) return reject(socket, 403, 'Forbidden');
    websocketServer.handleUpgrade(req, socket, head, (ws) => {
      websocketServer.emit('connection', ws, req, workspace, after);
    });
  } catch (error) {
    console.error('WebSocket authentication failed', error);
    reject(socket, 503, 'Service Unavailable');
  }
}

websocketServer.on('connection', (ws: WebSocket, _req: IncomingMessage, workspace: string, after: number) => {
  let lastSeq = after;
  let stopped = false;
  ws.once('close', () => { stopped = true; });
  ws.once('error', () => { stopped = true; });
  void (async () => {
    while (!stopped && ws.readyState === WebSocket.OPEN) {
      try {
        const events = await listWorkspaceEvents(await getDb(), workspace, lastSeq);
        for (const event of events) {
          if (stopped || ws.readyState !== WebSocket.OPEN) break;
          if (event.seq <= lastSeq) continue;
          ws.send(JSON.stringify(event.payload));
          lastSeq = event.seq;
        }
      } catch (error) {
        console.error('WebSocket event polling failed', error);
        ws.close(1011, 'Event stream unavailable');
        return;
      }
      if (lastSeq === after || ws.readyState === WebSocket.OPEN) await delay(200);
    }
  })();
});

function validOrigin(origin: string | undefined): boolean {
  if (!origin) return true;
  try {
    const parsed = new URL(origin);
    const allowed = new URL(config.webOrigin);
    return parsed.origin === allowed.origin;
  } catch {
    return false;
  }
}

function reject(socket: Duplex, status: number, text: string): void {
  if (socket.destroyed) return;
  socket.write(`HTTP/1.1 ${status} ${text}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  socket.destroy();
}

function delay(ms: number): Promise<void> { return new Promise((resolve) => setTimeout(resolve, ms)); }
