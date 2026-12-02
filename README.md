# Switchboard

Switchboard is a shared support inbox backend for the supplied Pigeon and mock OIDC services. The server stores inbound messages and replies in MongoDB, uses Redis for shared sessions and send limits, and provides workspace-scoped APIs and WebSocket events.

## Requirements

- Node.js 22 or newer
- Docker Desktop with Docker Compose

## Run locally

```sh
npm run scaffold:install
npm run up
npm run scaffold:server
npm run scaffold:web
```

The server listens on `PORT` (4000 by default); Vite serves the web app on port 5173. Configuration defaults are in `scaffold/server/src/config.ts`; `.env.example` lists the supported environment variables. Create a local `.env` only when you need to override defaults. Do not commit it.

For a clean clone, `switchboard.json` defines the assessment install and server start commands. The server can also be started with `npm run start:server`.

## Checks

```sh
npm run typecheck
npm test
npm run check:full
```

The full harness resets application data in MongoDB and Redis and starts its own server instances. Stop a development server before running it. The committed `CHECK_REPORT.json` records a score of 75/75 for Levels 1, 2, 3, and 5; Level 4 is not part of the public harness.

## Current scope

OIDC PKCE login, tenant checks, inbox-list API, inbound webhooks, durable replies, assignment checks, and replayable workspace WebSocket events are implemented. The React app is still the starter placeholder: a complete agent inbox UI and agent-facing reply workflow are not implemented. Private notes, search, and billing were also left out.
