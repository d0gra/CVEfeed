# Deploying on Hostinger

The app is deliberately boring to deploy: plain Node.js, no build step, no
database, no environment variables required. Pick the path that matches your
plan.

---

## Option A — Hostinger Node.js hosting (Premium / Business / Cloud)

This is the easiest route. Hostinger runs the app behind Passenger, so you only
point it at the entry file.

### 1. Get the code onto the server

**Via Git (recommended)** — in hPanel: **Website → Git**, add your repository
URL and branch, and deploy into a directory such as `cvefeed`.

**Or via File Manager / FTP** — upload the project, but **do not upload
`node_modules`**; Hostinger installs it for you.

### 2. Create the Node.js app

In hPanel go to **Advanced → Node.js** and click **Create application**:

| Field | Value |
| --- | --- |
| Node.js version | the **highest offered** — 24.x if available, else 22.x (see the note below) |
| Application mode | **Production** |
| Application root | the folder you deployed into, e.g. `cvefeed` |
| Application URL | your domain or subdomain |
| **Application startup file** | **`app.js`** (or `server.js` — both work) |

`app.js` sits at the project root because Passenger looks for it there by
default; `server.js` beside it is the same entry under the name most platform
presets expect, including Hostinger's own Express preset. Whichever a host
reaches for, it starts.

### 3. Install dependencies

On the same Node.js page click **Install Dependencies** (it runs `npm install`
against `package.json`). Wait for it to finish.

### 4. Start it

Click **Start** (or **Restart**). Open your domain — the dashboard loads
immediately and fills in as the feeds arrive, which takes 20–30 seconds on the
very first boot.

### Importing from GitHub instead

Hostinger's GitHub import reads `.env.example` and presents **every key it
finds** as a form, which looks like eighteen required settings. It is not.
Every one of them has a working default: a clean clone with nothing set but
the port serves the full feed from all five sources.

**Delete the `PORT` row.** It is the one entry that can break the deployment.
Hostinger assigns the port through `PORT`, and submitting that key with an
empty value shadows the assignment, so the app listens on 3000 while the proxy
looks elsewhere. The symptom is a 502 with a perfectly healthy application log.
The app warns about this at startup, but removing the row is better than
reading about it afterwards.

Of the rest, three are worth filling in and the other fourteen can be deleted
or left blank:

| Key | Value | Why |
| --- | --- | --- |
| `SITE_URL` | `https://yourdomain.com` | Canonical URLs, sitemap entries and Open Graph tags need an absolute origin. Behind a TLS-terminating proxy the request's own scheme is `http`, so this cannot be inferred. |
| `TRUST_PROXY` | `1` | How many reverse proxies sit in front of the app, so per-IP rate limits see the real client. `1` for Nginx alone, `2` if Cloudflare is also in front, `false` if the app is reached directly. Never `true`: that lets clients choose their own IP. |
| `GITHUB_TOKEN` | a read-only PAT | Raises the advisories limit to 5000/hour, and is what makes the public-PoC signal dependable: unauthenticated GitHub allows 60 requests an hour **per IP**, shared with every other site on a shared host. |
| `NVD_API_KEY` | a [free key](https://nvd.nist.gov/developers/request-an-api-key) | Raises NVD from 5 to 50 requests / 30s, which matters on a shared IP. |

Set **Build command** to nothing — there is no build step. The entry file can
be `app.js` or `server.js`; both exist and do the same thing.

If the install command is editable, use `npm ci --omit=dev`. The default
`npm install` pulls devDependencies too, which means the MCP SDK — used only
by the conformance test — ships to production: 139 packages instead of 79.
It does no harm beyond the weight, so it is worth changing but not worth
blocking on.

## Deploying with MongoDB

Follow this in order. The database is optional — skip the whole section and
the app runs from memory as it always has — but if you want it, step 2 is the
one that silently costs you the benefit when missed.

### 1. Make a user that can only do this job

The user in your connection string probably has `atlasAdmin`, which is what
the Atlas setup wizard hands out. This app reads and writes one database and
needs nothing else. In **Atlas → Database Access → Add New Database User**:

| Field | Value |
| --- | --- |
| Authentication | Password |
| Password | **Autogenerate**, then copy it |
| Database User Privileges | **Specific Privileges** → `readWrite` on database `cvefeed` |

A leaked app credential should cost you one database, not the cluster.

### 2. Let Hostinger reach the cluster

Atlas refuses connections from IPs that are not on its allowlist, and by
default that list holds whatever machine you set it up from. **Atlas → Network
Access → Add IP Address.** Either add Hostinger's outbound IP, if support will
tell you what it is, or allow `0.0.0.0/0`, which is how most platform
deployments work and is why step 1 matters.

Get this wrong and nothing breaks loudly: the app falls back to memory and
carries on, which is the intended behaviour but looks identical to the
database doing nothing for you.

### 3. Put the password where it is not a file

In hPanel, **Advanced → Node.js → Environment variables**:

| Key | Value |
| --- | --- |
| `MONGODB_URI` | `mongodb+srv://USER:PASSWORD@your-cluster.mongodb.net/?retryWrites=true&w=majority` |
| `MONGODB_DB` | `cvefeed` |
| `REFRESH_INTERVAL_MINUTES` | `0` |
| `SITE_URL` | `https://yourdomain.com` |

**Never put the connection string in a file in the repository.** Not in
`.env.example`, not in a config file, not in a comment. `.env` is gitignored
for local use only; on Hostinger the panel is the right place, because it keeps
the value out of the filesystem the deploy writes over.

If the password contains `@`, `:`, `/` or `%`, percent-encode it or the URI
will not parse — `@` becomes `%40`, and so on. Autogenerated Atlas passwords
are URI-safe, which is a good reason to use them.

### 4. Give cron the expensive part

`REFRESH_INTERVAL_MINUTES=0` stops the web process fetching, which is what
keeps it at roughly 50MB instead of 120MB. Something still has to do the work.
In **Advanced → Cron Jobs**:

```bash
*/20 * * * * cd ~/domains/yourdomain.com/public_html/cvefeed && /usr/bin/npm run refresh >/dev/null 2>&1
17 */12 * * * cd ~/domains/yourdomain.com/public_html/cvefeed && /usr/bin/npm run refresh:all >/dev/null 2>&1
```

The first keeps the feed current. The second also rebuilds exploit signals,
which is the 270MB job — twice a day is plenty, and it now peaks in a process
that exits rather than in the one serving your site.

Run `npm run refresh:all` once by hand after the first deploy so the site has
data immediately rather than at the next cron tick.

Three more jobs keep the enrichment and alerts going. Write them in the same
form as the two refresh jobs in the README ("Refreshing from cron"): Hostinger
runs a cron command without a shell, so `cd`, `&&` and `>/dev/null` fail, and
cron cannot see the panel's variables, so each job reads `.cvefeed.env`.

```bash
41 6 * * * env DISK_CACHE=false DOTENV_CONFIG_PATH=/home/<user>/domains/<domain>/.cvefeed.env /opt/alt/alt-nodejs24/root/bin/node /home/<user>/domains/<domain>/hbuilds/current/nodejs/scripts/refresh.js --require-db --epss
29 * * * * env DISK_CACHE=false DOTENV_CONFIG_PATH=/home/<user>/domains/<domain>/.cvefeed.env /opt/alt/alt-nodejs24/root/bin/node /home/<user>/domains/<domain>/hbuilds/current/nodejs/scripts/refresh.js --require-db --cveorg
7 * * * * env DISK_CACHE=false DOTENV_CONFIG_PATH=/home/<user>/domains/<domain>/.cvefeed.env /opt/alt/alt-nodejs24/root/bin/node /home/<user>/domains/<domain>/hbuilds/current/nodejs/scripts/refresh-deps.js
```

- `--epss` applies FIRST's daily EPSS file (published early UTC) to the CVEs
  already stored. It skips itself when that day's file is already in.
- `--cveorg` applies CVE.org changes since its last run, with CISA's SSVC
  decision points, to the CVEs already stored. After the first deploy, run
  the backfill below until it says none remain.
- `refresh-deps.js` refreshes Enterprise accounts' dependency matches and
  sends their alerts. It does nothing for Free accounts, and a Mongo lock
  stops two runs overlapping. It needs three more lines in `.cvefeed.env`:
  `SUPABASE_URL`, `SUPABASE_SECRET_KEY` and `ALERT_SECRET_KEY`, the same
  values as in the panel.
  Alert rules need `db/migrations/20261223100000_alert_rules.sql` applied to
  the Supabase project **before** the server that uses them is deployed;
  without it `/account/alerts` says alerts are not available and the job fails.

**CVE.org backfill, once.** The hourly job only sees the List's last 30 days
of changes. To give older CVEs their record, add a temporary job:

```bash
*/15 * * * * env DISK_CACHE=false DOTENV_CONFIG_PATH=/home/<user>/domains/<domain>/.cvefeed.env /opt/alt/alt-nodejs24/root/bin/node /home/<user>/domains/<domain>/hbuilds/current/nodejs/scripts/backfill-cveorg.js --limit 2000
```

Each run takes the newest CVEs still without a record and ends with
`backfill: N applied (M with SSVC), F failed, more remaining - run again`.
When a run says `none remaining`, delete the job.

The admin area (gateway dashboard, account plans, PoC moderation) is served
only at `/<ADMIN_PATH>`. Put `ADMIN_PATH=` and the output of
`openssl rand -hex 24` in the same env file and restart the app; without it
there is no admin area. Keep the value with your other secrets. An admin
reaches it from the "Admin dashboard" button on their own `/account` page.

### The GitHub App (optional)

With the app configured, `/scans/new` leads with **Install on GitHub**: people
pick repositories and each one is scanned straight away, with no key and no
workflow. Without it, the page offers the Action and the CLI as before.

1. Apply `db/migrations/20261221100000_github_app.sql` to the Supabase project.
2. Register the app at **GitHub → Settings → Developer settings → GitHub Apps
   → New GitHub App** (under the organisation, if it should belong to one):
   - Homepage URL: `https://<domain>`
   - Callback URL: `https://<domain>/github/callback`, with **Request user
     authorization (OAuth) during installation** ticked. Leave "Expire user
     authorization tokens" on: the token is used once and dropped.
   - Setup URL: leave empty (the callback above is used), and tick
     **Redirect on update**.
   - Webhook: active, URL `https://<domain>/github/webhook`, and a secret from
     `openssl rand -hex 32`.
   - Repository permissions: **Contents: Read-only** (Metadata: Read-only
     comes with it). Nothing else.
   - Subscribe to events: none need ticking for this phase; `installation`
     and `installation_repositories` are always sent.
   - Where can it be installed: **Any account** once it is ready for others;
     **Only on this account** while testing.
3. On the app's **Credentials** page (left sidebar), generate a client secret
   under **Client secrets → New secret** (shown once), and a private key under
   **Key pairs** (a `.pem` download). The app cannot be installed until a key
   exists.
4. Put six values in the panel's environment and in `.cvefeed.env`, then
   restart the app:

   ```bash
   GITHUB_APP_ID=<App ID>
   GITHUB_APP_SLUG=<the name in the app's public URL, github.com/apps/<slug>>
   GITHUB_APP_PRIVATE_KEY=<the .pem, base64-encoded: base64 -i key.pem | tr -d '\n'>
   GITHUB_WEBHOOK_SECRET=<the webhook secret>
   GITHUB_CLIENT_ID=<Client ID>
   GITHUB_CLIENT_SECRET=<the client secret>
   ```

5. Add a cron job so queued scans still run while Passenger has the app
   asleep. The web process runs them too; jobs are claimed one at a time, so
   both can:

   ```bash
   */5 * * * * env DISK_CACHE=false DOTENV_CONFIG_PATH=/home/<user>/domains/<domain>/.cvefeed.env /opt/alt/alt-nodejs24/root/bin/node /home/<user>/domains/<domain>/hbuilds/current/nodejs/scripts/github-jobs.js
   ```

Free accounts scan up to `GITHUB_FREE_REPO_LIMIT` repositories (default 3)
across their installs; Enterprise scans every one. GitHub's own "Recent
Deliveries" tab on the app shows each webhook and our answer, and can
redeliver one.

### 5. Check it actually connected

```bash
curl -s https://yourdomain.com/healthz
curl -s 'https://yourdomain.com/api/feed?limit=1' | head -c 300
```

A feed that returns records proves the app works; it does **not** prove Mongo
is being used, because the fallback is deliberately invisible. Check the logs
for `store ready` rather than `warm cache ready` — the second means it is
running from memory and the database is not connected.

### 6. Rotate anything that has been pasted around

A connection string that has been in a chat window, an email or a terminal
history is not a secret any more. Once the deployment works, generate a new
password in Atlas, update the panel variable, and restart. Nothing in the
repository needs changing, which is the point of keeping it out of files.

### Keeping the host small

Two settings do most of the work, and they go together:

| Key | Value | Why |
| --- | --- | --- |
| `MONGODB_URI` | your connection string | Records and exploit signals live in the database instead of the host: 11.8 MB of disk becomes 8 KB, and memory stops growing with the data. |
| `REFRESH_INTERVAL_MINUTES` | `0` | Stops the web process refreshing. Fetching and merging peaks around 120 MB, and parsing the exploit catalogues around 270 MB — enough to be killed on a small container. |

With both set, the app sits at roughly 50 MB at rest. Then give cron the work
the web process is no longer doing:

```bash
*/20 * * * * cd ~/domains/yourdomain.com/public_html/cvefeed && npm run refresh
17 */12 * * * cd ~/domains/yourdomain.com/public_html/cvefeed && npm run refresh:all
```

Put the connection string in hPanel's **Environment variables**, never in a
file you commit. If you are on a particularly tight plan, `node
--max-old-space-size=96 app.js` caps the heap; the app runs fine under it.

### A note on the Node version

Node 18 reached end of life on 30 April 2025 and Node 20 on 30 April 2026;
neither receives security patches. Node 24 is the current Active LTS. The code
targets 18.17+ and uses nothing newer, so 18 should work — but running an
unpatched runtime under a vulnerability dashboard is not a good look, so pick
the highest version the panel offers.

### 5. Optional: environment variables

Still on the Node.js page, use **Environment variables** to add any of these.
All are optional.

| Variable | Why you might set it |
| --- | --- |
| `NVD_API_KEY` | A [free NVD key](https://nvd.nist.gov/developers/request-an-api-key) raises the rate limit from 5 to 50 requests / 30s, making refreshes faster and more reliable on a busy shared IP. |
| `GITHUB_TOKEN` | Any read-only PAT raises the GitHub advisories limit to 5000 req/hour. |
| `NVD_MAX_PAGES` | Raise to `4`–`6` for a deeper feed if your plan has the CPU budget. |
| `CACHE_TTL_MINUTES` | Increase to `60` to be gentler on upstream feeds and your CPU quota. |
| `STALE_WHILE_REVALIDATE_MINUTES` | Default `360`. How long an idle app may answer from its last snapshot while refreshing behind the request, so the first visitor back never waits. |

Do **not** set `PORT` — Hostinger assigns it, and the app reads it
automatically.

> **Shared-hosting tip:** these plans suspend idle apps. The app re-warms itself
> on the next request from its disk snapshot, so the dashboard still appears
> instantly. For an always-warm feed, add a cron job (**Advanced → Cron Jobs**)
> running every 20 minutes:
>
> ```bash
> cd ~/domains/yourdomain.com/public_html/cvefeed && /opt/alt/alt-nodejs22/root/usr/bin/node scripts/warm-cache.js
> ```
>
> Adjust the path to match your Node version and app root.

---

## Option B — Hostinger VPS

You get a full OS, so run it under PM2 behind Nginx.

```bash
# 1. Node 22
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt-get install -y nodejs nginx git

# 2. App
sudo mkdir -p /var/www && cd /var/www
sudo git clone <your-repo-url> cvefeed && cd cvefeed
sudo npm install --omit=dev

# 3. Keep it running
sudo npm install -g pm2
pm2 start ecosystem.config.cjs
pm2 save && pm2 startup     # run the command it prints
```

Reverse proxy — `/etc/nginx/sites-available/cvefeed`:

```nginx
server {
    listen 80;
    server_name yourdomain.com;

    location / {
        proxy_pass         http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header   Host              $host;
        proxy_set_header   X-Real-IP         $remote_addr;
        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header   X-Forwarded-Proto $scheme;
    }
}
```

```bash
sudo ln -s /etc/nginx/sites-available/cvefeed /etc/nginx/sites-enabled/
sudo nginx -t && sudo systemctl reload nginx

# HTTPS
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d yourdomain.com
```

### Docker on a VPS

```bash
docker compose up -d --build
```

The compose file persists `.cache` in a named volume and passes `NVD_API_KEY` /
`GITHUB_TOKEN` through from your shell or a `.env` file.

---

## Verifying a deployment

```bash
curl https://yourdomain.com/healthz
curl 'https://yourdomain.com/api/feed?limit=1' | head -c 400
```

Check the agent surface too, since that is the part no browser will tell you
about:

```bash
curl -s https://yourdomain.com/llms.txt | head -5
curl -s -X POST https://yourdomain.com/mcp \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | head -c 200
```

`/healthz` reports cache age and the configured sources. The dashboard header
also shows a pill per source with its record count, so a feed that is failing is
visible at a glance.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| 503 / "Application failed to start" | Startup file is not `app.js`, or dependencies were never installed. Fix both on the Node.js page and Restart. |
| Dashboard loads but shows no records | The first fetch is still running. Wait ~30s and refresh; the header pills show progress. |
| Logs say `warm cache ready` not `store ready` | The app is running from memory: either `MONGODB_URI` is unset, or Atlas refused the connection. Check **Network Access** first — an IP that is not allowlisted is the usual cause, and the fallback hides it. |
| `MongoServerError: bad auth` | Wrong password, or special characters that need percent-encoding in the URI (`@` → `%40`). |
| Memory killed after deploy | `REFRESH_INTERVAL_MINUTES` is not `0`, so the web process is doing the 120–270MB refresh itself. Set it and add the cron jobs. |
| NVD pill shows "offline" | NVD rate-limited the shared IP (HTTP 403/429). Set `NVD_API_KEY`, or raise `CACHE_TTL_MINUTES`. Other sources keep working. |
| A "stale snapshot" banner | An upstream refresh failed and the last good data is being served. Usually transient. |
| High CPU on a shared plan | Lower `NVD_MAX_PAGES` to `1` and raise `CACHE_TTL_MINUTES` to `60`. |
| Changes not visible after a Git pull | Click **Restart** on the Node.js page; Passenger caches the running process. |
