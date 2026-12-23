/**
 * Delivering alerts: where a channel may point, how its secrets are kept, and
 * how a message gets there.
 *
 * A channel URL is supplied by an account and then requested by this server,
 * every hour, unattended. That is a server-side request forgery surface, so:
 *
 *   - Slack and Teams URLs must be on those services' own webhook hosts.
 *   - A generic webhook must be https, on port 443, and its host must resolve
 *     only to public addresses - checked at send time, and the connection is
 *     pinned to the address that was checked, so a DNS answer cannot change
 *     between the check and the request.
 *   - Redirects are not followed.
 *
 * URLs and webhook secrets are encrypted at rest with AES-256-GCM: a Slack
 * webhook URL is itself a credential to post into that channel.
 */
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import https from 'node:https';
import config from '../../config.js';

/* ---------- secrets at rest ---------- */

function key() {
  const raw = config.alertSecretKey;
  if (!raw) return null;
  const buf = /^[0-9a-f]{64}$/i.test(raw) ? Buffer.from(raw, 'hex') : Buffer.from(raw, 'base64');
  return buf.length === 32 ? buf : null;
}

export const alertsConfigured = () => Boolean(key());

export function encrypt(text) {
  const k = key();
  if (!k) throw new Error('ALERT_SECRET_KEY is not set (32 bytes, hex or base64).');
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', k, iv);
  const body = Buffer.concat([cipher.update(String(text), 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), body].map((b) => b.toString('base64')).join('.');
}

export function decrypt(sealed) {
  const k = key();
  if (!k) throw new Error('ALERT_SECRET_KEY is not set.');
  const [iv, tag, body] = String(sealed).split('.').map((p) => Buffer.from(p, 'base64'));
  const decipher = createDecipheriv('aes-256-gcm', k, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(body), decipher.final()]).toString('utf8');
}

/* ---------- where a channel may point ---------- */

const SLACK_HOSTS = [/^hooks\.slack\.com$/i];
// Teams' incoming webhooks moved to Power Automate Workflows; both the old
// connector hosts (until Microsoft retires them) and the new ones are allowed.
const TEAMS_HOSTS = [
  /^[a-z0-9-]+\.webhook\.office\.com$/i,
  /^prod-\d+\.[a-z0-9-]+\.logic\.azure\.com$/i,
  /^[a-z0-9.-]+\.environment\.api\.powerplatform\.com$/i,
];

/** A short, safe description of a URL for the page: host and the last 4 characters. */
export const urlHint = (url) => {
  try {
    const u = new URL(url);
    return `${u.host}/…${url.slice(-4)}`;
  } catch {
    return 'invalid';
  }
};

/**
 * Whether `url` may be used for a channel of `kind`. Returns `{ ok, error? }`.
 * Static checks only; the address check for webhooks happens at send time.
 */
export function checkChannelUrl(kind, url) {
  let u;
  try {
    u = new URL(String(url ?? '').trim());
  } catch {
    return { ok: false, error: 'That is not a URL.' };
  }
  if (u.protocol !== 'https:') return { ok: false, error: 'The URL must start with https://.' };
  if (u.username || u.password) return { ok: false, error: 'The URL must not carry a username or password.' };
  if (u.port && u.port !== '443') return { ok: false, error: 'The URL must use the standard https port.' };
  if (String(url).length > 2000) return { ok: false, error: 'The URL is too long.' };
  const host = u.hostname;
  if (kind === 'slack' && !SLACK_HOSTS.some((re) => re.test(host))) {
    return { ok: false, error: 'A Slack channel needs a Slack incoming-webhook URL (https://hooks.slack.com/services/…).' };
  }
  if (kind === 'teams' && !TEAMS_HOSTS.some((re) => re.test(host))) {
    return { ok: false, error: 'A Teams channel needs a Teams Workflows webhook URL (…logic.azure.com or …powerplatform.com).' };
  }
  if (kind === 'webhook') {
    if (isIP(host) || isIP(host.replace(/^\[|\]$/g, ''))) return { ok: false, error: 'Use a host name, not an IP address.' };
    if (/^(localhost|.*\.local|.*\.internal|.*\.localhost)$/i.test(host) || !host.includes('.')) {
      return { ok: false, error: 'The webhook must be on a public host.' };
    }
  }
  return { ok: true };
}

/** Whether an address is one a webhook may never reach. */
export function isPrivateAddress(address) {
  const ip = String(address).toLowerCase();
  if (isIP(ip) === 4) {
    const [a, b] = ip.split('.').map(Number);
    return (
      a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || // CGNAT
      (a === 169 && b === 254) || // link-local, cloud metadata
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0) ||
      (a === 198 && (b === 18 || b === 19))
    );
  }
  if (isIP(ip) === 6) {
    if (ip === '::' || ip === '::1') return true;
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip);
    if (mapped) return isPrivateAddress(mapped[1]);
    return /^(fc|fd|fe8|fe9|fea|feb|ff)/.test(ip) || ip.startsWith('64:ff9b:') || ip.startsWith('2001:db8');
  }
  return true;
}

/** Resolve a host and refuse it unless every address is public. Returns one address to pin. */
export async function resolvePublic(host, { resolve = lookup } = {}) {
  const answers = await resolve(host, { all: true, verbatim: true });
  if (!answers?.length) throw new Error('The host does not resolve.');
  const bad = answers.find((a) => isPrivateAddress(a.address));
  if (bad) throw new Error('The host resolves to a private or reserved address.');
  return answers[0];
}

/* ---------- signing ---------- */

/** `t=<unix>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`, as Stripe does. */
export function signature(secret, body, at = Math.floor(Date.now() / 1000)) {
  const mac = createHmac('sha256', secret).update(`${at}.${body}`).digest('hex');
  return `t=${at},v1=${mac}`;
}

export const newSecret = () => `whsec_${randomBytes(24).toString('hex')}`;

/* ---------- sending ---------- */

const TIMEOUT_MS = 10_000;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** One POST, connected to a pinned address, no redirects. */
function post(url, body, headers, { address, family } = {}) {
  return new Promise((resolve) => {
    const u = new URL(url);
    const req = https.request(
      {
        method: 'POST',
        host: u.hostname,
        servername: u.hostname,
        port: 443,
        path: `${u.pathname}${u.search}`,
        headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'User-Agent': config.userAgent, ...headers },
        timeout: TIMEOUT_MS,
        ...(address ? { lookup: (_h, _o, cb) => cb(null, address, family) } : {}),
      },
      (res) => {
        res.resume(); // the body is not read; only the status matters
        resolve({ status: res.statusCode });
      },
    );
    req.on('timeout', () => req.destroy(new Error('timed out')));
    req.on('error', (error) => resolve({ error: error.message }));
    req.end(body);
  });
}

/**
 * Send one payload to one channel, with up to 3 attempts on network errors,
 * 429 and 5xx. Returns `{ ok, status?, error?, attempts }`.
 */
export async function deliver(channel, payload, { send = post, resolve = lookup, backoffMs = 1000 } = {}) {
  let url;
  try {
    url = decrypt(channel.url_enc);
  } catch {
    return { ok: false, error: 'The channel URL could not be decrypted; add it again.', attempts: 0 };
  }
  const allowed = checkChannelUrl(channel.kind, url);
  if (!allowed.ok) return { ok: false, error: allowed.error, attempts: 0 };

  const body = JSON.stringify(payload);
  const headers = {};
  if (channel.kind === 'webhook' && channel.secret_enc) {
    try {
      headers['X-CVEfeed-Signature'] = signature(decrypt(channel.secret_enc), body);
    } catch {
      return { ok: false, error: 'The webhook secret could not be decrypted; rotate it.', attempts: 0 };
    }
  }

  let pin;
  try {
    // Slack and Teams hosts are fixed by the allow-list; a generic webhook's
    // host is whatever the account typed, so it is checked here, every time.
    pin = channel.kind === 'webhook' ? await resolvePublic(new URL(url).hostname, { resolve }) : undefined;
  } catch (error) {
    return { ok: false, error: error.code === 'ENOTFOUND' ? 'The host does not resolve.' : error.message, attempts: 0 };
  }

  let last = {};
  let attempts = 0;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    attempts = attempt;
    last = await send(url, body, headers, pin ?? {});
    if (last.status >= 200 && last.status < 300) return { ok: true, status: last.status, attempts: attempt };
    const retryable = last.error || last.status === 429 || last.status >= 500;
    if (!retryable || attempt === 3) break;
    await sleep(backoffMs * 2 ** (attempt - 1));
  }
  return {
    ok: false,
    status: last.status,
    error: last.error ?? (last.status >= 300 && last.status < 400 ? `Redirected (HTTP ${last.status}); use the final URL.` : `HTTP ${last.status}`),
    attempts,
  };
}

export default { encrypt, decrypt, checkChannelUrl, isPrivateAddress, resolvePublic, signature, newSecret, deliver, urlHint, alertsConfigured };
