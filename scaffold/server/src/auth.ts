import { createHash, createPublicKey, randomBytes, verify as verifySignature } from 'node:crypto';
import type { Request, Response } from 'express';
import { config } from './config.js';
import { getRedis } from './redis.js';

const sessionCookie = 'switchboard_session';
const sessionSeconds = 8 * 60 * 60;
const authStateSeconds = 5 * 60;
const clockSkewSeconds = 60;

export type WorkspaceMembership = { id: string; role: 'admin' | 'agent' };
export type SessionUser = { sub: string; name?: string; email?: string; workspaces: WorkspaceMembership[] };
type OidcMetadata = { issuer: string; authorization_endpoint: string; token_endpoint: string; jwks_uri: string };
type Jwk = JsonWebKey & { kid?: string; alg?: string; use?: string };
type AuthTransaction = { state: string; nonce: string; verifier: string };

let discoveryCache: { until: number; value: OidcMetadata } | undefined;
let jwksCache: { until: number; keys: Jwk[] } | undefined;

export async function beginLogin(res: Response): Promise<void> {
  const metadata = await discovery();
  const state = randomBytes(32).toString('base64url');
  const nonce = randomBytes(32).toString('base64url');
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  const transaction: AuthTransaction = { state, nonce, verifier };
  await getRedis().set(`oidc:state:${state}`, JSON.stringify(transaction), 'EX', authStateSeconds);

  const authorize = new URL(metadata.authorization_endpoint);
  authorize.search = new URLSearchParams({
    client_id: config.oidc.clientId,
    redirect_uri: config.oidc.redirectUri,
    response_type: 'code',
    scope: 'openid profile email',
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  }).toString();
  res.redirect(302, authorize.toString());
}

export async function finishLogin(req: Request, res: Response): Promise<void> {
  const { code, state, error } = req.query;
  if (error || typeof code !== 'string' || typeof state !== 'string' || state.length > 256) {
    res.status(400).send('Sign in was not completed.');
    return;
  }
  const key = `oidc:state:${state}`;
  const rawTransaction = await getRedis().eval(
    "local value=redis.call('GET',KEYS[1]); if value then redis.call('DEL',KEYS[1]); end; return value",
    1,
    key,
  ) as string | null;
  if (!rawTransaction) { res.status(400).send('Invalid or expired sign-in state.'); return; }
  const transaction = JSON.parse(rawTransaction) as AuthTransaction;
  if (transaction.state !== state) { res.status(400).send('Invalid sign-in state.'); return; }

  const metadata = await discovery();
  const tokenResponse = await fetch(metadata.token_endpoint, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: config.oidc.redirectUri,
      client_id: config.oidc.clientId,
      client_secret: config.oidc.clientSecret,
      code_verifier: transaction.verifier,
    }),
    signal: AbortSignal.timeout(10_000),
  });
  if (!tokenResponse.ok) { res.status(401).send('Identity provider rejected the sign-in.'); return; }
  const tokens = await tokenResponse.json() as { id_token?: unknown };
  if (typeof tokens.id_token !== 'string') { res.status(401).send('Identity provider returned no ID token.'); return; }

  const user = await validateIdToken(tokens.id_token, transaction.nonce, metadata);
  const sessionId = randomBytes(32).toString('base64url');
  await getRedis().set(`session:${sessionId}`, JSON.stringify(user), 'EX', sessionSeconds);
  setSessionCookie(req, res, sessionId, sessionSeconds);
  res.redirect(302, config.webOrigin);
}

export async function loadSession(req: Request): Promise<SessionUser | null> {
  return loadSessionFromCookie(req.headers.cookie);
}

export async function loadSessionFromCookie(cookieHeader: string | undefined): Promise<SessionUser | null> {
  const sessionId = readCookie(cookieHeader, sessionCookie);
  if (!sessionId || !/^[A-Za-z0-9_-]{40,}$/.test(sessionId)) return null;
  const raw = await getRedis().get(`session:${sessionId}`);
  if (!raw) return null;
  try {
    const user = JSON.parse(raw) as SessionUser;
    return isSessionUser(user) ? user : null;
  } catch {
    return null;
  }
}

export function hasWorkspace(user: SessionUser, workspaceId: string): boolean {
  return user.workspaces.some((membership) => membership.id === workspaceId);
}

export function clearSessionCookie(req: Request, res: Response): void {
  setSessionCookie(req, res, '', 0);
}

function setSessionCookie(req: Request, res: Response, value: string, maxAge: number): void {
  const secure = process.env.NODE_ENV === 'production' || req.secure || req.header('x-forwarded-proto') === 'https';
  const parts = [`${sessionCookie}=${value}`, 'Path=/', 'HttpOnly', 'SameSite=Lax', `Max-Age=${maxAge}`];
  if (secure) parts.push('Secure');
  res.setHeader('Set-Cookie', parts.join('; '));
}

function readCookie(header: string | undefined, name: string): string | null {
  for (const part of (header ?? '').split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0 || part.slice(0, separator).trim() !== name) continue;
    return decodeURIComponent(part.slice(separator + 1).trim());
  }
  return null;
}

async function discovery(): Promise<OidcMetadata> {
  if (discoveryCache && discoveryCache.until > Date.now()) return discoveryCache.value;
  const expectedIssuer = new URL(config.oidc.issuer).toString().replace(/\/$/, '');
  const response = await fetch(`${expectedIssuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(10_000) });
  if (!response.ok) throw new Error(`OIDC discovery failed (${response.status})`);
  const metadata = await response.json() as OidcMetadata;
  if (typeof metadata.issuer !== 'string' || metadata.issuer.replace(/\/$/, '') !== expectedIssuer) throw new Error('OIDC issuer mismatch');
  for (const endpoint of [metadata.authorization_endpoint, metadata.token_endpoint, metadata.jwks_uri]) {
    if (typeof endpoint !== 'string' || new URL(endpoint).origin !== new URL(expectedIssuer).origin) throw new Error('OIDC endpoint is invalid');
  }
  discoveryCache = { until: Date.now() + 5 * 60_000, value: metadata };
  return metadata;
}

async function validateIdToken(token: string, expectedNonce: string, metadata: OidcMetadata): Promise<SessionUser> {
  const segments = token.split('.');
  if (segments.length !== 3) throw new Error('Malformed ID token');
  const header = decodeJson(segments[0]) as { alg?: unknown; kid?: unknown };
  const claims = decodeJson(segments[1]) as Record<string, unknown>;
  if (header.alg !== 'RS256' || typeof header.kid !== 'string') throw new Error('Unsupported ID token signature');

  let key = await signingKey(metadata.jwks_uri, header.kid);
  if (!key) {
    jwksCache = undefined;
    key = await signingKey(metadata.jwks_uri, header.kid);
  }
  if (!key) throw new Error('ID token signing key was not found');
  const publicKey = createPublicKey({ key: JSON.parse(JSON.stringify(key)), format: 'jwk' });
  const validSignature = verifySignature(
    'RSA-SHA256',
    Buffer.from(`${segments[0]}.${segments[1]}`),
    publicKey,
    Buffer.from(segments[2], 'base64url'),
  );
  if (!validSignature) throw new Error('ID token signature is invalid');

  const now = Math.floor(Date.now() / 1000);
  const audiences = typeof claims.aud === 'string' ? [claims.aud] : claims.aud;
  if (claims.iss !== metadata.issuer) throw new Error('ID token issuer is invalid');
  if (!Array.isArray(audiences) || !audiences.includes(config.oidc.clientId)) throw new Error('ID token audience is invalid');
  if (audiences.length > 1 && claims.azp !== config.oidc.clientId) throw new Error('ID token authorized party is invalid');
  if (typeof claims.exp !== 'number' || claims.exp <= now - clockSkewSeconds) throw new Error('ID token has expired');
  if (typeof claims.iat !== 'number' || claims.iat > now + clockSkewSeconds) throw new Error('ID token issued-at time is invalid');
  if (typeof claims.nbf === 'number' && claims.nbf > now + clockSkewSeconds) throw new Error('ID token is not active yet');
  if (claims.nonce !== expectedNonce) throw new Error('ID token nonce is invalid');
  if (typeof claims.sub !== 'string' || !claims.sub) throw new Error('ID token subject is invalid');
  const workspaces = parseWorkspaces(claims.workspaces);
  if (!workspaces.length) throw new Error('ID token contains no workspace memberships');
  return {
    sub: claims.sub,
    ...(typeof claims.name === 'string' ? { name: claims.name } : {}),
    ...(typeof claims.email === 'string' ? { email: claims.email } : {}),
    workspaces,
  };
}

async function signingKey(uri: string, kid: string): Promise<Jwk | null> {
  if (!jwksCache || jwksCache.until < Date.now()) {
    const response = await fetch(uri, { signal: AbortSignal.timeout(10_000) });
    if (!response.ok) throw new Error(`OIDC JWKS fetch failed (${response.status})`);
    const body = await response.json() as { keys?: Jwk[] };
    jwksCache = { until: Date.now() + 5 * 60_000, keys: Array.isArray(body.keys) ? body.keys : [] };
  }
  return jwksCache.keys.find((key) => key.kid === kid && key.alg === 'RS256' && key.use === 'sig') ?? null;
}

function decodeJson(value: string): unknown {
  try { return JSON.parse(Buffer.from(value, 'base64url').toString('utf8')); }
  catch { throw new Error('Malformed ID token JSON'); }
}

function parseWorkspaces(value: unknown): WorkspaceMembership[] {
  if (!Array.isArray(value)) return [];
  return value.flatMap((item): WorkspaceMembership[] => {
    if (!item || typeof item !== 'object') return [];
    const membership = item as Record<string, unknown>;
    if (typeof membership.id !== 'string' || !membership.id || (membership.role !== 'admin' && membership.role !== 'agent')) return [];
    return [{ id: membership.id, role: membership.role }];
  });
}

function isSessionUser(value: unknown): value is SessionUser {
  if (!value || typeof value !== 'object') return false;
  const user = value as Record<string, unknown>;
  return typeof user.sub === 'string' && Array.isArray(user.workspaces)
    && user.workspaces.every((workspace) => !!workspace && typeof workspace === 'object'
      && typeof (workspace as Record<string, unknown>).id === 'string'
      && ((workspace as Record<string, unknown>).role === 'admin' || (workspace as Record<string, unknown>).role === 'agent'));
}
