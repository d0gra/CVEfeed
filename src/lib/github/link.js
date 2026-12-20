/**
 * Linking a GitHub App install to a cvefeed account, safely.
 *
 * GitHub's redirect after an install carries `installation_id` in the query
 * string, and anyone can type a query string. So an install is linked only
 * when all three hold:
 *
 *   1. the flow was started from a signed-in page here: a one-time `state`,
 *      kept as a digest with the account it belongs to, ten minutes long;
 *   2. the browser that comes back is the one that started it: a nonce in an
 *      HttpOnly cookie, scoped to /github, must match the state's. Without
 *      this, someone could start a flow on their own account and send the
 *      link to a victim, whose install would then land in the sender's
 *      account;
 *   3. the GitHub user who comes back can see the install: their OAuth code
 *      is exchanged for a token, used once to list their installs, and
 *      dropped.
 */
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import config from '../../config.js';
import { authorizeUrl, exchangeUserCode, installUrl, userInstallations } from './appAuth.js';
import { putLinkState, takeLinkState } from './store.js';
import { linkInstallation } from './sync.js';

export const LINK_COOKIE = 'cvefeed_gh';
export const LINK_COOKIE_PATH = '/github';
const digest = (text) => createHash('sha256').update(String(text)).digest('hex');

/**
 * Start linking for a signed-in owner. With an installationId, the install
 * already exists (made on GitHub directly), so the user is only asked to
 * authorise; without one they are sent to install the app.
 *
 * @returns {{ url: string, nonce: string }} where to send the browser, and the cookie value to set
 */
export async function startLink({ owner, installationId = null }) {
  const state = randomBytes(24).toString('base64url');
  const nonce = randomBytes(24).toString('base64url');
  await putLinkState(digest(state), {
    owner,
    nonce: digest(nonce),
    ...(installationId ? { installationId: Number(installationId) } : {}),
  });
  return { url: installationId ? authorizeUrl(state) : installUrl(state), nonce };
}

/** The cookie header value for a nonce, or for clearing it. */
export function linkCookie(nonce, { secure = true } = {}) {
  const base = `${LINK_COOKIE}=${nonce ?? ''}; Path=${LINK_COOKIE_PATH}; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;
  return nonce ? `${base}; Max-Age=600` : `${base}; Max-Age=0`;
}

/** One cookie from a Cookie header. */
export function readCookie(header, name) {
  for (const part of String(header ?? '').split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return null;
}

const sameDigest = (a, b) => {
  const x = Buffer.from(String(a ?? ''), 'utf8');
  const y = Buffer.from(String(b ?? ''), 'utf8');
  return x.length === y.length && x.length > 0 && timingSafeEqual(x, y);
};

/**
 * Finish linking from GitHub's redirect.
 *
 * @returns {Promise<{ status: string, installationId?: number, repos?: number, enabled?: number, limit?: number, queued?: number }>}
 *   status: linked | claimed | requested | finish | expired | mismatch | denied | not_yours | error
 */
export async function finishLink(
  { code, state, installationId, setupAction, cookieNonce },
  { exchange = exchangeUserCode, list = userInstallations, link = linkInstallation } = {},
) {
  // An organisation member asked an owner to approve: nothing is installed yet.
  if (setupAction === 'request') return { status: 'requested' };
  // Installed on GitHub directly, with no flow of ours behind it. The page
  // asks a signed-in person to authorise, which starts one.
  if (!state) return installationId ? { status: 'finish', installationId: Number(installationId) } : { status: 'expired' };

  const record = await takeLinkState(digest(state));
  if (!record) return { status: 'expired' };
  if (!sameDigest(record.nonce, digest(cookieNonce ?? ''))) return { status: 'mismatch' };
  if (!code) return { status: 'denied' };

  const target = Number(installationId || record.installationId);
  if (!Number.isSafeInteger(target) || target <= 0) return { status: 'error' };

  const userToken = await exchange(code);
  const installs = await list(userToken);
  const found = installs.find(
    (i) => Number(i.id) === target && (i.app_id == null || String(i.app_id) === String(config.githubAppId)),
  );
  if (!found) return { status: 'not_yours' };

  const result = await link({ owner: record.owner, installation: found });
  return { ...result, installationId: target };
}

export default { startLink, finishLink, linkCookie, readCookie, LINK_COOKIE, LINK_COOKIE_PATH };
