# Deploying `verderer run` (M10 — continuous operation)

`verderer run` turns Verderer from a manual demo into a self-running watchdog: it re-observes the
curated set on each target's own cadence (`interval` in `data/targets.toml`, default 1 day),
observes only what is *due* through the polite M9 layer (robots.txt, per-host rate-limiting,
conditional GET), appends any diffs, and fires the alert pipeline (`verderer notify`) on each new
diff. Schedule state (`verderer-data/schedule-state.json`) persists per-target `next_due`, so a
restart resumes exactly where it left off — it never re-hits a target that ran minutes ago.

Two shapes:

- **`verderer run --once`** — process exactly the currently-due targets and exit. Ideal under an
  external timer (cron / systemd timer / a Kubernetes CronJob). One tick, then gone.
- **`verderer run`** — a long-lived loop: process the due set, sleep until the next target is
  due (capped by `--poll`, default 300 s, so config/state changes are picked up), repeat.
  Ideal as a supervised service (systemd, Docker, a process manager).

Both fire alerts by default; pass `--no-notify` to observe + record without alerting, and the
usual `--subscriptions` / `--smtp-*` / `--email-from` flags to configure delivery (see
`verderer notify --help` and `data/subscriptions.toml`).

The kernel binaries (`verderer-ledger`, `verderer-verify`) must be on `PATH` or discoverable next to
the repo (`cargo build --release --manifest-path rust/Cargo.toml`). The Python package must be
installed (`pip install -e .`). Run as an unprivileged user; the only writable state is
`--data-dir` (default `./verderer-data`).

---

## Option A — systemd service (long-lived loop)

`/etc/systemd/system/verderer.service`:

```ini
[Unit]
Description=Verderer watchdog (continuous re-observation + alerts)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=verderer
WorkingDirectory=/opt/verderer
Environment=PATH=/opt/verderer/.venv/bin:/opt/verderer/rust/target/release:/usr/bin:/bin
ExecStart=/opt/verderer/.venv/bin/python -m verderer --data-dir /var/lib/verderer run --poll 300
Restart=on-failure
RestartSec=30
# Hardening: Verderer needs only its data dir writable.
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/verderer
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now verderer.service
journalctl -u verderer.service -f          # watch it observe + alert
```

## Option B — systemd timer (periodic `--once`)

Prefer this if you want the OS, not a long-lived process, to own the cadence.

`/etc/systemd/system/verderer.service` (oneshot):

```ini
[Unit]
Description=Verderer watchdog tick (one pass over the due set)
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=verderer
WorkingDirectory=/opt/verderer
Environment=PATH=/opt/verderer/.venv/bin:/opt/verderer/rust/target/release:/usr/bin:/bin
ExecStart=/opt/verderer/.venv/bin/python -m verderer --data-dir /var/lib/verderer run --once
```

`/etc/systemd/system/verderer.timer`:

```ini
[Unit]
Description=Run Verderer every 15 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=15min
Persistent=true

[Install]
WantedBy=timers.target
```

```bash
sudo systemctl enable --now verderer.timer
```

The timer cadence is just how often Verderer *wakes up*; whether a target is actually re-observed
is decided per target by its `interval` (a 15-minute tick over a 12-hour target simply finds it
not due and does nothing — cheap).

## Option C — cron (periodic `--once`)

```cron
# m h dom mon dow   command
*/15 * * * *  cd /opt/verderer && .venv/bin/python -m verderer --data-dir /var/lib/verderer run --once >> /var/log/verderer.log 2>&1
```

## Option D — Docker

```dockerfile
FROM python:3.11-slim
# Build the Rust kernel in a builder stage (omitted) and COPY the two binaries onto PATH:
COPY --from=build /src/rust/target/release/verderer-ledger /usr/local/bin/
COPY --from=build /src/rust/target/release/verderer-verify /usr/local/bin/
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -e .
VOLUME /data
ENTRYPOINT ["python", "-m", "verderer", "--data-dir", "/data"]
CMD ["run", "--poll", "300"]
```

```bash
docker build -t verderer .
docker run -d --name verderer -v verderer-data:/data --restart unless-stopped verderer
docker logs -f verderer
```

---

## Where the blobs live (M14a — the store port)

Verderer stores every observed artifact (page bytes, datasets, WARCs) **content-addressed** —
the key *is* the hash of the bytes. The backend is a port, chosen by environment, so moving
from a laptop to the cloud is config, never a code change:

| `VERDERER_STORE` | Backend | Use |
|---|---|---|
| *(unset)* | local filesystem, under `--data-dir/blobs` | dev, tests, a single-box deployment |
| `s3` | any **S3-compatible** bucket | production |

"S3-compatible" is deliberate: **Cloudflare R2**, **Backblaze B2**, **AWS S3**, and a
self-hosted **MinIO** all speak the same API, so Verderer is never welded to one vendor.

```bash
pip install -e ".[s3]"            # brings in boto3

export VERDERER_STORE=s3
export VERDERER_S3_BUCKET=verderer
export VERDERER_S3_ENDPOINT=https://<account-id>.r2.cloudflarestorage.com   # omit for AWS S3
export VERDERER_S3_ACCESS_KEY=...        # never put these in a file — env only
export VERDERER_S3_SECRET_KEY=...
export VERDERER_S3_REGION=auto           # "auto" for R2; a real region for AWS/B2
python -m verderer observe epa-ghgrp     # everything else is unchanged
```

Endpoints per provider: **R2** `https://<account-id>.r2.cloudflarestorage.com` (region `auto`);
**Backblaze B2** `https://s3.<region>.backblazeb2.com`; **AWS S3** omit the endpoint and set a
real region; **MinIO** `http://127.0.0.1:9000`.

**Why a third-party bucket is an acceptable production dependency here** — and the ledger is
not. A blob is only ever *referenced by hash* from an attested leaf, and a proof bundle
re-hashes the bytes it carries. So a store that serves the wrong bytes, loses an object, or is
seized **cannot forge history**: the hash won't match and verification fails closed. The
store's honesty is checkable, so it doesn't have to be trusted. The Merkle log is a different
matter, which is why it stays in the Rust kernel with signed checkpoints, witnesses, and
anchors.

Under systemd, put the credentials in a root-owned `EnvironmentFile` rather than the unit:

```ini
[Service]
EnvironmentFile=/etc/verderer/s3.env      # chmod 600, root:root
```

## Running continuously in the cloud (M15) — GitHub Actions

The zero-cost way to make Verderer a *running* watchdog (not a snapshot). A scheduled workflow
(`.github/workflows/watch.yml`, scheduled every 6 h; GitHub often runs it closer to every 12 h) restores the ledger, re-observes the curated set,
has DigiCert and FreeTSA timestamp the new log head, redeploys the site, sends alerts, persists
the new ledger state, and mirrors the checkpoint — all on a public repo, so the Actions minutes
are free.

**One-time setup (the signing key is yours alone to hold):**

```bash
# 1) Generate the log's signing key (whoever holds it IS the log operator).
python -m verderer keygen           # prints the key JSON to stdout, the public key to stderr
```

2. Copy the **entire JSON line** it printed. In GitHub: your repo → **Settings → Secrets and
   variables → Actions → New repository secret**. Name it **`VERDERER_SIGNING_KEY`**, paste the
   JSON as the value, Save. (The private key never leaves your machine except into GitHub's
   encrypted secret store; the workflow writes it to disk only at runtime and never commits it.)
3. **Publish the public key** (the `stderr` line) in the README so verifiers can pin it —
   `verderer verify-consistency … --pubkey <that hex>` and any bundle check are only meaningful
   against a key pinned from a trusted channel.
4. Kick the first run: repo → **Actions → watch → Run workflow** (or `gh workflow run watch.yml`).

After that it runs itself on that schedule. The append-only ledger lives on a `state` branch (the key
excluded); the site is force-published to `gh-pages` each run; both are safe to inspect. To
pause it, disable the workflow in the Actions tab. To move blobs off the repo onto S3 later, set
the `VERDERER_S3_*` secrets (see above) — no code change.

### Timestamps

Each run asks two independent RFC 3161 authorities to timestamp the signed checkpoint
(`verderer anchor --tsa digicert,freetsa`). The tokens are stored beside the ledger and ride in
every proof bundle built from that checkpoint, so a verifier can state "existed no later than T"
on the authorities' word rather than the operator's. An authority is only asked when the
checkpoint has changed, and a timestamp service being down never fails the run — that run's
proofs simply carry fewer anchors (or none) and say so.

### Keeping the signing key and the ledger safe

Nobody without write access can push to the repository, protected or not; the things worth
defending against are a stolen login or token, a mistake, and third-party code that runs inside
the workflow. The workflow covers the last one itself:

- every action is pinned to a full commit SHA, so a re-pointed tag cannot change what runs;
- the private key is written to disk only for the observe step and cut down to its public half
  (`scripts/public_key_only.py`) before any package install or site build - later steps only
  read the signed checkpoint, they never sign;
- the checkout leaves no push token behind in `.git/config`.

The rest is repository settings, which only the owner can change:

- **`state` branch:** a ruleset that blocks force-pushes and deletion. The ledger is append-only
  and each run fast-forwards this branch, so the rule costs nothing and stops history being
  rewritten or wiped with a stolen token.
- **`main` branch:** block force-pushes and deletion, and require the `check` status to pass
  before merging. Whatever is on `main` is what the next scheduled run executes with the key.
- **Actions:** allow only actions pinned to a full commit SHA.
- Two-factor authentication on the owning account matters more than all of the above.

If the key ever did leak, earlier history stays provable: every checkpoint is timestamped by
outside authorities and mirrored to independent archives, so a rewritten log would contradict
copies the holder of the key cannot alter. Rotate the key, publish the new public half, and say so.

### Sources that stop answering

A fetch that fails is retried within the hour, since most failures are transient. After 12
failures in a row the source is treated as down rather than flaky and is tried on its own
`interval` instead, so a dead host is not requested four times a day for ever - but a return is
still caught. A host that was already gone when its watch began has no response to record; the
site lists those apart, with the date an outside archive last captured them.

### Alerts

`data/subscriptions.toml` defines three channels, each **off until its destination is set** —
nothing secret is committed, and nothing is sent anywhere by default. One alert is one change
(everything found between two recorded versions, as one headline, with a link to its page);
error-page churn is never alerted; history from before a subscription's `since` date is not
replayed. The shipped subscriptions fire on high-severity changes.

| Channel | Switch it on | What arrives |
|---|---|---|
| Webhook | `gh secret set VERDERER_ALERT_WEBHOOK` (paste the URL) | A JSON POST (`verderer.alert/v2`). It carries `text` and `content`, so a Slack-, Mattermost- or Discord-style incoming webhook displays it without an adapter. |
| GitHub issue | `gh variable set VERDERER_ALERT_ISSUES --body owner/repo` | An issue labelled `change-alert` on that repository; GitHub notifies everyone watching it. |
| Email | `gh secret set VERDERER_ALERT_EMAIL` plus the relay: `VERDERER_SMTP_HOST`, `VERDERER_SMTP_PORT`, `VERDERER_SMTP_USER`, `VERDERER_SMTP_PASSWORD`, `VERDERER_SMTP_FROM` | A plain-text message per change (STARTTLS when a user is set). |

Check what would be sent without sending it: `verderer notify --dry-run`. A delivery that fails
is retried on the next run; one that succeeded is never repeated.

For a summary instead of every change, the site publishes a weekly digest (`/digest`) and a feed
with one item per completed week (`/digest.xml`).

## Mirroring the checkpoint (M14b-2)

After each export/deploy, push the signed checkpoint beyond the operator's control:

```bash
python -m verderer mirror --verify
```

This submits the live `checkpoint` URL to the **Wayback Machine** and the git repo (including
`gh-pages`) to **Software Heritage**, then fetches the Wayback copy back and confirms it is
byte-identical. No accounts or keys; each mirror is fail-soft. Run it after deploys (or from
cron alongside `verderer run --once`) — archives rate-limit, so don't fire it every tick.

## Operating notes

- **Cadence lives in the data.** Set each target's `interval` (`"6h"`, `"12h"`, `"1d"`, `"90s"`)
  in `data/targets.toml`. Fast-moving or deletion-risk targets get a shorter interval; a large
  dataset that rarely changes gets a longer one. A frequent cadence on an unchanged page is
  cheap — the polite layer conditional-GETs, so the server returns a `304` and nothing is logged.
- **A tick is idempotent and crash-safe.** Schedule state is written atomically after each
  target, and alert delivery is de-duplicated per (subscription, event), so a killed process or
  an overlapping run never double-observes or double-alerts. A failed target is retried soon
  (a short, capped backoff), not dropped until its next full cycle.
- **Don't run two loops against one data dir.** They'd race on the ledger and schedule state.
  Pick the service *or* the timer, not both.
- **Verification is independent of the scheduler.** `verderer verify` and a downloaded proof
  bundle verify offline regardless of whether `verderer run` is up — the courtesy/scheduling layer
  is never part of the trust core.
