# Verderer

*(formerly Druid)*

> A tamper-evident record of what the government's environmental data said, and how it's being changed.

**Live: [verderer.satchelhamilton.com](https://verderer.satchelhamilton.com).** The public
record, with downloadable proof bundles, WARCs and offline verification in your browser.

![The Verderer home page: sources watched, changes detected and signed log entries](docs/img/home.png)

Verderer keeps watch on a curated set of important US government environmental pages
and datasets (22 right now). About twice a day it re-checks the set (each source on its
own schedule, from twice a day to weekly), records what it saw in a signed,
tamper-evident log, and flags the changes that matter: a definition swapped, a
threshold edited, a dataset that quietly shifted. Byte-level noise gets ignored.

The part I care most about is the **proof bundle**. You can download one for any source
and verify it **offline**, without trusting the government or me. There's already a
volunteer rescue community doing great archiving work (EDGI, PEDP, End-of-Term, Data
Rescue Project), and Verderer is meant to sit next to them. It adds two things none of
them treat as primary: **proof that an observation is intact**, and **classified
detection of manipulation**.

**Status:** the roadmap is complete (2026-07-21) and the watchdog runs on its own. A
GitHub Actions workflow re-checks the curated set on a schedule (about twice a day, since GitHub delays scheduled jobs), and the record has
already caught its first real change. See [ROADMAP.md](ROADMAP.md).

## What's in it

- **The log.** A Merkle log written in Rust, with C2SP signed checkpoints published as
  tile files, so a verifier can recompute proofs with no live service.
- **Time anchors.** Every scheduled run has DigiCert and FreeTSA timestamp the log head
  (RFC 3161), so live proofs carry an independent "existed no later than". On top of
  that, a Bitcoin-confirmed OpenTimestamps proof over the live checkpoint verifies
  offline against the block header it carries.
- **Witnesses and gossip.** Multi-party witness cosignatures with quorum verification.
  And `verderer verify-consistency` proves, offline and under a pinned key, that a later
  checkpoint *extends* an earlier one, so a forked, shrunk or rewritten log gets caught.
- **Change detection.** Five layers, over static pages, JS-rendered tools and
  scientific/tabular datasets (CSV/JSON, NetCDF/HDF, zip/xlsx). It compares numbers
  across units (`10 ppb` == `0.010 ppm`), does structure- and table-aware diffs,
  suppresses rendered-DOM noise, and treats a limit in a PFAS or NAAQS table row as a
  regulatory number.
- **Triage.** Ranks reworded passages and drafts plain-language summaries for a reviewer.
- **Archives.** Every observation is stored as a standard WARC that any archive tool can
  read (`verderer export` ships them). A federated overlay cross-references third-party
  archives (Wayback CDX) against Verderer's own attested record and badges what carries
  a proof.
- **Polite collection.** It honors robots.txt (Disallow + Crawl-delay), rate-limits per
  host with backoff, and uses conditional GET, so a `304` logs nothing.
- **Running it.** `verderer run` re-observes each target on its own cadence, appends
  diffs and fires alerts. It's restart-safe, with `--once` for cron/systemd (see
  [docs/deployment.md](docs/deployment.md)). Storage is S3-portable, and there are
  independent mirrors and an independently run witness.
- **The public site.** A browsable Astro record written in plain language: one *change*
  per comparison with its net effect, reversals linked, error-page churn set aside.
  It has a [weekly digest](https://verderer.satchelhamilton.com/digest) (and
  `/digest.xml`), RSS, search, and in-browser (WASM) offline proof verification. Alerts
  go out per change over a webhook, email or a GitHub issue
  ([docs/deployment.md](docs/deployment.md#alerts)).
- **Hardening.** Hypothesis fuzzing checks that the differ and the WARC reader never
  crash on untrusted bytes, and a 100k-leaf scale test checks that inclusion and
  consistency proofs stay logarithmic.

## Pin the log's key

Checkpoints of the live log are C2SP signed notes under the origin
`verderer.watchdog/m1-log`, with this Ed25519 public key (operating since 2026-07-20):

```
5ba707a9c137b726d5494d73d9d946e581969cbc65f01dab5e3bcf83a52a24db
```

Pin it from here (or from an independent mirror of this README), then bind your checks to
it: `verderer verify-consistency gossip.json --pubkey <hex above>`. A proof verified only
under a bundle's *own* embedded key proves internal consistency. The pinned key is what
ties it to Verderer's log. (The bootstrap snapshot from 2026-07-16 to 2026-07-20 was
signed by a development key that's now retired. It stays archived under the
`pre-m15-snapshot` tag and on the Wayback/Software Heritage mirrors, and bundles
downloaded from it remain offline-valid under their own embedded key.)

---

## Run it

**Prerequisites:** Python ≥ 3.11 and a Rust toolchain (the trust core is in Rust).
Check `python --version` and `cargo --version`.

```bash
# 1) Build the trust kernel (the Merkle log + offline verifier)
cargo build --release --manifest-path rust/Cargo.toml

# 2) The Python pipeline
python -m venv .venv
source .venv/Scripts/activate        # Windows Git Bash; PowerShell: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"              # once

python -m verderer targets              # list the curated targets
python -m verderer observe epa-ghgrp    # fetch + content-address + diff + append a signed leaf
python -m verderer log                  # print the observation / diff timeline
python -m verderer verify               # recompute the Merkle tree + check the signed checkpoint
python -m verderer anchor --tsa digicert,freetsa     # timestamp via independent TSAs (over HTTP)
python -m verderer bundle epa-ghgrp -o proof.json    # export a self-verifying proof bundle
python -m verderer verify-bundle proof.json          # verify it offline, anchors included
python -m verderer tiles                             # (re)publish the C2SP tile files for the ledger
python -m verderer export --out web/public           # build the public record: record.json + RSS + checkpoint + tiles
python -m verderer notify --dry-run                   # push alerts to webhook/email subscriptions (data/subscriptions.toml)
python -m verderer run --once                          # observe every due target once + fire alerts (cron/systemd)
python -m verderer run                                 # long-lived watchdog loop (see docs/deployment.md)
python -m verderer consistency -o gossip.json          # prove the current checkpoint extends a recorded baseline (M13a)
python -m verderer verify-consistency gossip.json --pubkey <hex>   # a client verifies a gossip bundle offline
```

### The public record (Astro site)

```bash
python -m verderer export --out web/public           # generate record.json + feed.xml from the ledger
cp web/public/record.json web/src/data/           # (the `npm --prefix web run export` script does both)
cd web && npm install
npm run build:wasm                                # compile the verifier to WASM (needs Rust + wasm-bindgen-cli)
npm run dev                                        # browse the record at http://localhost:4321
```

A browsable, static-leaning record: recent classified changes, per-target timelines
(attested observations + diffs with evidence), per-event permalinks, a subscribable **RSS
feed** (`/feed.xml`, plus per-target feeds), and a **`/verify` page that checks a downloaded
proof bundle entirely in your browser** (WebAssembly, so nothing is uploaded and you trust neither
the source nor Verderer). The home page has client-side search over the classified changes,
and `verderer notify` pushes each new change to webhook, email or GitHub-issue subscriptions. The site also serves
the log itself (`/checkpoint` plus the C2SP `/tile/…` files), so an independent verifier
can fetch tiles and recompute inclusion proofs with no live service (M2c).

The anchor gives a **time bound** ("existed no later than T"): `verderer anchor` submits the
checkpoint to independent third-party TSAs (**DigiCert**, **FreeTSA**), whose roots ship
pinned in the verifier, so `verify-bundle` checks those anchors offline with no extra
flags. An offline, self-hosted dev TSA is available via `--tsa dev` (proves the mechanism,
not independence; verify it with `--root verderer-data/ledger/dev-tsa-root.pem`).

`observe` a target twice with content that changed in between and Verderer flags the
specific change (e.g. a watched term disappearing). `verify` proves the ledger hasn't
been altered. Corrupt any stored leaf and it reports `INVALID`. The trust core
(`rust/ledger-core`) also produces inclusion/consistency proofs and an **offline**
verifier (`verderer-verify`) that confirms a record against a signed checkpoint trusting
neither the source nor Verderer. Runtime state lives in `./verderer-data/` (gitignored).

### Commands

| Command | What it does |
|---|---|
| `python -m verderer observe <id>` | Observe one target now |
| `pytest` | Run the tests |
| `ruff check . && pydoclint src/verderer scripts && mypy src` | Lint, docstrings (Google style, checked against each signature), strict typecheck |
| `cd rust && cargo clippy --all-targets -- -D warnings` | Lint the trust kernel, docs included (`missing_docs`, `# Errors` sections) |
| `npm --prefix web run lint` | Every site helper export has TSDoc and a declared return type |

---

## Project docs

| Doc | What's in it |
|---|---|
| [DESIGN.md](DESIGN.md) | The full design and the reasons behind it. |
| [ROADMAP.md](ROADMAP.md) | The milestone checklist (complete as of 2026-07-21). |
| [`docs/`](docs/) | Architecture decision records (ADRs). |

## Tech stack

Python 3.11+ pipeline (`httpx`, `BeautifulSoup`, `cryptography`, `pandas`, and optionally
`playwright` for the render collector) with a content-addressed store and an append-only
signed ledger. The M1 trust kernel adds a **Rust** tile-based Merkle log (C2SP tlog-tiles)
+ a WASM offline verifier; later milestones add an `xarray` collector, FastAPI +
SQLite/Litestream, and an Astro public record on Cloudflare R2/Pages. See
[DESIGN.md §3](DESIGN.md).

## License

Apache-2.0, see [LICENSE](LICENSE). The verifier must be open and independently
auditable for the proof bundles to mean anything; the security model *requires* OSS.
