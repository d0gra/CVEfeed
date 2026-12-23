import 'dotenv/config';
import path from 'node:path';

const int = (value, fallback) => {
  const n = Number.parseInt(value ?? '', 10);
  return Number.isFinite(n) ? n : fallback;
};

const bool = (value, fallback) => {
  if (value === undefined || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(String(value).toLowerCase());
};

const clamp = (n, min, max) => Math.min(max, Math.max(min, n));

/**
 * Which proxies Express may believe about the client address (`trust proxy`).
 *
 * `true` would trust every X-Forwarded-For entry, so req.ip became whatever the
 * client typed and every per-IP limit could be dodged (GHSA-h7mm-pxmj-65cr).
 * Default 1: one reverse proxy (the documented Nginx) sits in front. Set 2 when
 * Cloudflare also does, "false" with no proxy, or a comma-separated list of
 * proxy addresses or subnets. "true" is refused rather than honoured.
 */
export function parseTrustProxy(value) {
  const raw = String(value ?? '').trim().toLowerCase();
  if (raw === '') return 1;
  if (['false', 'no', 'off', '0'].includes(raw)) return false;
  if (/^\d+$/.test(raw)) return clamp(Number(raw), 0, 10);
  if (['true', 'yes', 'on'].includes(raw)) return 1;
  const list = raw.split(',').map((s) => s.trim()).filter(Boolean);
  return list.length ? list : 1;
}

export /** ADMIN_PATH, with or without slashes, if it is long and random enough to use. */
function adminPathFrom(value) {
  const path = String(value ?? '').trim().replace(/^\/+|\/+$/g, '');
  if (!path) return '';
  if (!/^[A-Za-z0-9_-]{24,128}$/.test(path)) {
    console.warn('[cvefeed] ADMIN_PATH ignored: use 24-128 letters, digits, - or _ (e.g. openssl rand -hex 24). The admin area is off.');
    return '';
  }
  return path;
}

const config = {
  port: int(process.env.PORT, 3000),
  trustProxy: parseTrustProxy(process.env.TRUST_PROXY),
  sources: (process.env.SOURCES || 'nvd,kev,github,euvd,cisa')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean),
  cacheTtlMs: clamp(int(process.env.CACHE_TTL_MINUTES, 20), 1, 1440) * 60_000,
  // How far past the TTL a snapshot may still be served instantly while a
  // refresh runs behind it. This is what spares the first visitor after an
  // idle period the full upstream round trip. 0 disables it and goes back to
  // blocking on every expiry.
  staleWhileRevalidateMs: clamp(int(process.env.STALE_WHILE_REVALIDATE_MINUTES, 360), 0, 10080) * 60_000,
  refreshIntervalMs: clamp(int(process.env.REFRESH_INTERVAL_MINUTES, 20), 0, 1440) * 60_000,
  // Whether web workers may refresh the data themselves. Off by default when a
  // database is configured: a refresh peaks at 170-270MB and V8 keeps that
  // heap afterwards, so a worker that refreshes once stays that size. With
  // this off, workers only read, and scripts/refresh.js - run from cron - owns
  // every refresh. Turn it on only where no cron is available, and expect the
  // memory to follow.
  webRefresh: bool(process.env.WEB_REFRESH, false),
  // When the last external refresh is older than this, /healthz says so. The
  // point is that a cron job which has quietly stopped is visible, rather
  // than the feed simply getting older while everything reports healthy.
  staleAfterMs: clamp(int(process.env.STALE_AFTER_MINUTES, 60), 5, 10080) * 60_000,
  nvdDays: clamp(int(process.env.NVD_DAYS, 7), 1, 120),
  // Pages of 2,000. Ten covers a heavy week of NVD activity in one run.
  nvdMaxPages: clamp(int(process.env.NVD_MAX_PAGES, 10), 1, 25),
  nvdApiKey: process.env.NVD_API_KEY || '',
  // KEV-only records older than this are dropped from the feed so the dashboard
  // shows current activity rather than the full historical catalog. 0 keeps all.
  kevDays: clamp(int(process.env.KEV_DAYS, 90), 0, 36500),
  githubToken: process.env.GITHUB_TOKEN || '',
  // Exploit-availability signals. These are large, slow-moving downloads, so
  // they get their own long TTL rather than riding the feed's.
  exploitSources: (process.env.EXPLOIT_SOURCES || 'exploitdb,metasploit,nuclei,poc,vulncheck')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean),
  exploitTtlMs: clamp(int(process.env.EXPLOIT_TTL_HOURS, 12), 1, 720) * 3_600_000,
  // How long the first build may wait for them before serving without. The
  // feed is more useful on time than complete.
  exploitBudgetMs: clamp(int(process.env.EXPLOIT_BUDGET_SECONDS, 25), 1, 300) * 1000,
  vulncheckToken: process.env.VULNCHECK_TOKEN || '',
  // Inbound rate limiting (per client IP, per minute). 0 disables a limiter.
  rateWindowMs: clamp(int(process.env.RATE_WINDOW_SECONDS, 60), 1, 3600) * 1000,
  apiRateMax: clamp(int(process.env.API_RATE_MAX, 120), 0, 100_000),
  mcpRateMax: clamp(int(process.env.MCP_RATE_MAX, 60), 0, 100_000),
  pageRateMax: clamp(int(process.env.PAGE_RATE_MAX, 240), 0, 100_000),
  // The shared bucket for the upstream lookup fan-out: a burst of this many,
  // then a steady trickle. Sized to stay well under GitHub's 60/hour anon
  // budget even when every lookup spends one request against it. 0 disables.
  lookupBurst: clamp(int(process.env.LOOKUP_BURST, 15), 0, 10_000),
  lookupRefillPerSec: Number.parseFloat(process.env.LOOKUP_REFILL_PER_SEC || '0.2') || 0.2,
  // Dependency sweeps. One batched OSV query covers a thousand coordinates
  // and the sweep pages through them, so packages are cheap: the cost is the
  // advisory detail fan-out, which has its own cap. A real app's lockfile
  // runs to several hundred packages; at 600 a typical one lost a quarter of
  // its packages unchecked, which is a wrong answer, not a slow one.
  depsMaxPackages: clamp(int(process.env.DEPS_MAX_PACKAGES, 2000), 1, 5000),
  depsMaxAdvisories: clamp(int(process.env.DEPS_MAX_ADVISORIES, 500), 1, 2000),
  // What the whole service may ask of OSV.dev, whoever is asking. OSV
  // publishes no hard quota but asks clients to batch and be reasonable;
  // these keep a busy hour (or one abusive caller) from turning into a flood.
  // Batches: a burst of 20, then one every 10s (360 an hour). Advisory detail:
  // a burst of 1,500, then 4 a second (~14,000 an hour). Only cache misses
  // spend either. 0 disables a bucket.
  osvBatchBurst: clamp(int(process.env.OSV_BATCH_BURST, 20), 0, 10_000),
  osvBatchRefillPerSec: Number.parseFloat(process.env.OSV_BATCH_REFILL_PER_SEC || '0.1') || 0.1,
  osvDetailBurst: clamp(int(process.env.OSV_DETAIL_BURST, 1500), 0, 100_000),
  osvDetailRefillPerSec: Number.parseFloat(process.env.OSV_DETAIL_REFILL_PER_SEC || '4') || 4,
  // Sweeps per IP per hour. The expensive request on the service, so it gets
  // its own budget rather than sharing the general API allowance - but loose
  // enough that a CI job checking its lockfile on every commit fits inside it.
  depsRateMax: clamp(int(process.env.DEPS_RATE_MAX, 60), 0, 10_000),
  // The homepage's try-it box: no account, so a tight per-IP budget, a
  // smaller lockfile, and nothing saved. 0 turns it off.
  depsTryRateMax: clamp(int(process.env.DEPS_TRY_RATE_MAX, 5), 0, 1000),
  depsTryMaxPackages: clamp(int(process.env.DEPS_TRY_MAX_PACKAGES, 300), 1, 2000),
  // Largest manifest accepted. A package-lock.json for a real project runs to
  // hundreds of kilobytes, and one at the package cap runs past a megabyte -
  // well past the 64kb cap on everything else.
  depsMaxManifestBytes: clamp(int(process.env.DEPS_MAX_MANIFEST_KB, 4096), 16, 8192) * 1024,
  // Whether POST /api/dependencies/check needs an API key or a signed-in
  // session. Only takes effect where Supabase is configured - a self-hosted
  // copy with no accounts has nothing to check a key against and stays open.
  depsRequireAuth: bool(process.env.DEPS_REQUIRE_AUTH, true),
  // How many scans each account keeps in its history.
  scanHistoryKeep: clamp(int(process.env.SCAN_HISTORY_KEEP, 100), 1, 1000),
  // Community PoC submissions.
  // Submissions are held for review and never shown publicly until approved;
  // auto-approve is for a trusted, private instance only and is off by default.
  pocAutoApprove: bool(process.env.POC_AUTO_APPROVE, false),
  // Secret for the moderation endpoints. Unset disables them (approve via the
  // database directly). Reuses REFRESH_TOKEN if no dedicated one is set.
  pocModerationToken: process.env.POC_MODERATION_TOKEN || process.env.REFRESH_TOKEN || '',
  // Max submissions accepted per IP per hour.
  pocSubmitMax: clamp(int(process.env.POC_SUBMIT_MAX, 5), 0, 1000),
  // Largest PoC body accepted, in characters. express.json's 64kb cap sits above it.
  pocMaxChars: clamp(int(process.env.POC_MAX_CHARS, 20_000), 500, 60_000),
  // CAPTCHA. With a Cloudflare Turnstile secret the widget is used and verified
  // server-side; without one, a built-in signed challenge is the gate. The
  // HMAC secret keeps the built-in challenge stateless; it falls back to a
  // random per-process value when unset (challenges then reset on restart).
  turnstileSecret: process.env.TURNSTILE_SECRET || '',
  turnstileSiteKey: process.env.TURNSTILE_SITE_KEY || '',
  captchaSecret: process.env.CAPTCHA_SECRET || '',
  // Per-entity cache entries - one per CVE looked up - are capped, because
  // /cve/:id answers for any published CVE and nothing stops a crawler from
  // walking all 300,000 of them.
  cacheMaxEntries: clamp(int(process.env.CACHE_MAX_ENTRIES, 500), 20, 50_000),
  // Mongo holds what the host should not: entries read one at a time rather
  // than scanned. Unset means the app keeps everything in memory, as before.
  mongoUri: process.env.MONGODB_URI || '',
  mongoDb: process.env.MONGODB_DB || 'cvefeed',
  mongoPoolSize: clamp(int(process.env.MONGODB_POOL_SIZE, 5), 1, 50),
  mongoTimeoutMs: clamp(int(process.env.MONGODB_TIMEOUT_SECONDS, 10), 2, 60) * 1000,
  diskCache: bool(process.env.DISK_CACHE, true),
  diskCacheDir: path.resolve(process.cwd(), process.env.DISK_CACHE_DIR || '.cache'),
  // Canonical origin for links search engines and agents must agree on. Falls
  // back to the request's own host, which is right in development and wrong
  // behind a proxy that terminates TLS, so set it in production.
  siteUrl: (process.env.SITE_URL || '').replace(/\/+$/, ''),
  // Public contact address for the About page, Organization markup and the
  // Server Card. Unset, no address is published; the GitHub issue tracker is
  // always offered as the contact route. Validated loosely so a typo cannot
  // put something that is not an address into structured data.
  contactEmail: /^[^\s@<>"']+@[^\s@<>"']+\.[a-z]{2,}$/i.test(process.env.CONTACT_EMAIL || '') ? process.env.CONTACT_EMAIL : '',
  // Search Console and Bing Webmaster Tools ownership tokens, written into a
  // meta tag on every page. Not secrets. Anything not token-shaped is ignored.
  googleSiteVerification: /^[\w-]{10,100}$/.test(process.env.GOOGLE_SITE_VERIFICATION || '') ? process.env.GOOGLE_SITE_VERIFICATION : '',
  bingSiteVerification: /^[\w-]{10,100}$/.test(process.env.BING_SITE_VERIFICATION || '') ? process.env.BING_SITE_VERIFICATION : '',
  refreshToken: process.env.REFRESH_TOKEN || '',
  // Microsoft Clarity project ID (heatmaps and session recordings). Unset
  // means no Clarity tag on any page. IDs are short alphanumeric strings;
  // anything else is ignored rather than written into a script.
  clarityProjectId: /^[a-z0-9]{4,32}$/i.test(process.env.CLARITY_PROJECT_ID || '') ? process.env.CLARITY_PROJECT_ID : '',
  // The shared secret the Supabase MCP gateway signs its requests with.
  // Unset disables /internal entirely, which is the same convention the
  // moderation and refresh endpoints follow: absent means off, not open.
  gatewaySecret: process.env.GATEWAY_SECRET || '',
  // Public Supabase values, used by the OAuth consent page. Both are meant
  // to be in a page: the publishable key identifies the project and grants
  // nothing on its own. Unset, /oauth/consent says so rather than breaking.
  supabaseUrl: (process.env.SUPABASE_URL || '').replace(/\/+$/, ''),
  supabasePublishableKey: process.env.SUPABASE_PUBLISHABLE_KEY || '',
  // Server-side only, and the one secret in here that must never reach a
  // page: it bypasses RLS entirely. The admin dashboard reads the gateway's
  // views with it; the browser only ever sees the rows it returns.
  supabaseSecretKey: process.env.SUPABASE_SECRET_KEY || '',
  // Encrypts alert channel URLs and webhook secrets at rest (AES-256-GCM).
  // 32 bytes, as 64 hex characters or base64. Unset, alerts cannot be set up.
  alertSecretKey: process.env.ALERT_SECRET_KEY || '',
  // The GitHub App that adds repositories without a key or a workflow. All
  // six values come from the app's settings page on GitHub; with any missing,
  // the app is off and /scans/new offers the Action and CLI as before. The
  // private key may be pasted with real newlines, with \n, or base64-encoded.
  githubAppId: (process.env.GITHUB_APP_ID || '').trim(),
  githubAppSlug: /^[a-z0-9-]{1,64}$/i.test((process.env.GITHUB_APP_SLUG || '').trim()) ? process.env.GITHUB_APP_SLUG.trim() : '',
  githubAppPrivateKey: process.env.GITHUB_APP_PRIVATE_KEY || '',
  githubWebhookSecret: process.env.GITHUB_WEBHOOK_SECRET || '',
  githubClientId: (process.env.GITHUB_CLIENT_ID || '').trim(),
  githubClientSecret: process.env.GITHUB_CLIENT_SECRET || '',
  githubApiUrl: (process.env.GITHUB_API_URL || 'https://api.github.com').replace(/\/+$/, ''),
  githubWebUrl: (process.env.GITHUB_WEB_URL || 'https://github.com').replace(/\/+$/, ''),
  // How many repositories a Free account's installs may scan. Enterprise has no cap.
  githubFreeRepoLimit: clamp(int(process.env.GITHUB_FREE_REPO_LIMIT, 3), 0, 1000),
  // Lockfiles read from one repository per scan, nearest the root first.
  githubMaxLockfiles: clamp(int(process.env.GITHUB_MAX_LOCKFILES, 25), 1, 200),
  // Where the admin dashboard, moderation and their APIs live: one long
  // random path segment (`openssl rand -hex 24`). Unset or too short, and
  // there is no admin area at all. It is not the gate - every admin API still
  // demands an admin session or the moderation token - but it keeps the area
  // off the map: nothing links to it, robots.txt does not name it.
  adminPath: adminPathFrom(process.env.ADMIN_PATH),
  // Where the MCP endpoint actually lives now. Unset, this app still serves
  // /mcp as the real thing and says nothing about a move - which is what a
  // self-hosted copy wants. Set, and /mcp starts pointing callers at the
  // gateway instead.
  mcpGatewayUrl: (process.env.MCP_GATEWAY_URL || '').replace(/\/+$/, ''),
  // The date the local endpoint stops answering at all. Unset, it keeps
  // answering indefinitely with a deprecation notice attached, because
  // cutting agents off on a date nobody chose is worse than a long warning.
  mcpLegacyUntil: process.env.MCP_LEGACY_UNTIL || '',
  // How far a signed request's timestamp may sit from ours. The window is
  // the whole of the replay protection - there is no nonce store - which is
  // affordable because these calls only read.
  gatewaySkewMs: clamp(int(process.env.GATEWAY_SKEW_SECONDS, 300), 30, 3600) * 1000,
  // One trusted caller, so this is a backstop against a leaked secret being
  // hammered rather than a fairness limit between callers.
  internalRateMax: clamp(int(process.env.INTERNAL_RATE_MAX, 600), 0, 100_000),
  requestTimeoutMs: clamp(int(process.env.REQUEST_TIMEOUT_SECONDS, 25), 5, 120) * 1000,
  // Registers ask that a client identify itself and say where to complain.
  // The old default pointed at https://github.com/ - a placeholder that gave
  // a reviewer looking at the traffic nothing to go on. SITE_URL is the
  // deployment's own address, which is the honest answer; without it the
  // string says so rather than inventing a contact.
  userAgent:
    process.env.USER_AGENT ||
    `CVEfeed/1.0 (${
      (process.env.SITE_URL || '').replace(/\/+$/, '') || 'unconfigured deployment, set SITE_URL'
    }; aggregates public vulnerability feeds)`,
};

export default config;
