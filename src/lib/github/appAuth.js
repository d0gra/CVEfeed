/**
 * Talking to GitHub as the cvefeed GitHub App.
 *
 * Two kinds of credential, both short-lived and neither ever stored:
 *   - the app's own JWT, signed here with its private key (RS256, ten minutes
 *     at most, as GitHub allows), used only to ask for an installation token;
 *   - an installation token, an hour long, that reads the repositories that
 *     one install was given. Held in memory until five minutes before it ends.
 *
 * No Octokit: a signed JWT and a few fetches are all of it, and node:crypto
 * already does RS256.
 */
import { createPrivateKey, createSign } from 'node:crypto';
import config from '../../config.js';

const API_VERSION = '2022-11-28';
const USER_AGENT = 'cvefeed-github-app';

/** All six settings present: the app can install, receive webhooks and link accounts. */
export const githubAppConfigured = () =>
  Boolean(
    config.githubAppId &&
      config.githubAppSlug &&
      config.githubAppPrivateKey &&
      config.githubWebhookSecret &&
      config.githubClientId &&
      config.githubClientSecret,
  );

/**
 * The private key as GitHub gave it, however the host's env form mangled it:
 * real newlines, literal \n, or the whole PEM base64-encoded.
 */
export function readPrivateKey(value) {
  let text = String(value ?? '').trim();
  if (!text) return null;
  if (!text.includes('-----BEGIN')) {
    try {
      text = Buffer.from(text, 'base64').toString('utf8').trim();
    } catch {
      return null;
    }
  }
  text = text.replace(/\\n/g, '\n');
  try {
    return createPrivateKey(text);
  } catch {
    return null;
  }
}

const b64url = (input) => Buffer.from(input).toString('base64url');

/**
 * The app's JWT. Issued a minute in the past so a clock a little ahead of
 * GitHub's is not refused, and nine minutes long so it stays inside the ten.
 */
export function appJwt({ appId = config.githubAppId, privateKey = config.githubAppPrivateKey, now = Date.now() } = {}) {
  const key = typeof privateKey === 'object' && privateKey ? privateKey : readPrivateKey(privateKey);
  if (!key || !appId) throw new Error('The GitHub App is not configured: GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY are needed.');
  const iat = Math.floor(now / 1000) - 60;
  const header = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const payload = b64url(JSON.stringify({ iat, exp: iat + 540, iss: String(appId) }));
  const signature = createSign('RSA-SHA256').update(`${header}.${payload}`).sign(key).toString('base64url');
  return `${header}.${payload}.${signature}`;
}

/**
 * One request to the GitHub API. JSON in and out unless `raw` is asked for.
 * Errors carry the status so a caller can tell 404 (gone, or no access) from
 * an outage.
 */
export async function githubRequest(path, { token, method = 'GET', body, raw = false, accept } = {}) {
  const url = /^https:\/\//.test(path) ? path : `${config.githubApiUrl}${path}`;
  const response = await fetch(url, {
    method,
    headers: {
      Accept: accept ?? (raw ? 'application/vnd.github.raw+json' : 'application/vnd.github+json'),
      'User-Agent': USER_AGENT,
      'X-GitHub-Api-Version': API_VERSION,
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(config.requestTimeoutMs),
    redirect: 'follow',
  });
  if (!response.ok) {
    let message = `GitHub returned ${response.status}.`;
    try {
      const parsed = await response.json();
      if (parsed?.message) message = `GitHub returned ${response.status}: ${String(parsed.message).slice(0, 200)}`;
    } catch {
      /* the status says enough */
    }
    const error = new Error(message);
    error.status = response.status;
    throw error;
  }
  if (raw) return response.text();
  if (response.status === 204) return null;
  return response.json();
}

/* ---------- installation tokens ---------- */

const tokens = new Map(); // installationId -> { token, expiresAt }
const MARGIN_MS = 5 * 60_000;

/** A token for one install, from memory while it has five minutes left. */
export async function installationToken(installationId, { now = Date.now() } = {}) {
  const id = String(installationId);
  const held = tokens.get(id);
  if (held && held.expiresAt - MARGIN_MS > now) return held.token;
  const answer = await githubRequest(`/app/installations/${encodeURIComponent(id)}/access_tokens`, {
    method: 'POST',
    token: appJwt({ now }),
  });
  const expiresAt = Date.parse(answer?.expires_at) || now + 60 * 60_000;
  if (tokens.size > 1000) tokens.clear();
  tokens.set(id, { token: answer.token, expiresAt });
  return answer.token;
}

/** Forget an install's token: it was uninstalled or suspended. */
export const forgetInstallationToken = (installationId) => tokens.delete(String(installationId));

/* ---------- the user who links an install ---------- */

/**
 * Swap the OAuth code from GitHub's redirect for that user's token. The token
 * is used once, to list the installs they can see, and then dropped.
 */
export async function exchangeUserCode(code) {
  const response = await fetch(`${config.githubWebUrl}/login/oauth/access_token`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json', 'User-Agent': USER_AGENT },
    body: JSON.stringify({ client_id: config.githubClientId, client_secret: config.githubClientSecret, code }),
    signal: AbortSignal.timeout(config.requestTimeoutMs),
  });
  const parsed = await response.json().catch(() => null);
  if (!response.ok || !parsed?.access_token) {
    const error = new Error(parsed?.error_description || parsed?.error || `GitHub returned ${response.status}.`);
    error.code = parsed?.error || 'exchange_failed';
    throw error;
  }
  return parsed.access_token;
}

/** Every install of this app the user can reach, up to a thousand. */
export async function userInstallations(userToken) {
  const out = [];
  for (let page = 1; page <= 10; page++) {
    const answer = await githubRequest(`/user/installations?per_page=100&page=${page}`, { token: userToken });
    const list = answer?.installations ?? [];
    out.push(...list);
    if (list.length < 100) break;
  }
  return out;
}

/** Where to send someone to install the app, carrying our state through. */
export const installUrl = (state) =>
  `${config.githubWebUrl}/apps/${encodeURIComponent(config.githubAppSlug)}/installations/new?state=${encodeURIComponent(state)}`;

/** Where to send someone who installed on GitHub directly, to prove who they are. */
export const authorizeUrl = (state, redirectUri) =>
  `${config.githubWebUrl}/login/oauth/authorize?client_id=${encodeURIComponent(config.githubClientId)}` +
  `&state=${encodeURIComponent(state)}${redirectUri ? `&redirect_uri=${encodeURIComponent(redirectUri)}` : ''}`;

export default {
  githubAppConfigured,
  readPrivateKey,
  appJwt,
  githubRequest,
  installationToken,
  forgetInstallationToken,
  exchangeUserCode,
  userInstallations,
  installUrl,
  authorizeUrl,
};
