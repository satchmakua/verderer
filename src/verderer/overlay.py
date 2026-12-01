"""M7 — federated overlay index + verification badging (DESIGN §8, §10 risk-coverage).

Verderer observes a *curated* set; the volunteer rescue ecosystem (Wayback, OSF, Dataverse,
Perma.cc, PEDP) has already archived far more. This overlay cross-references those
third-party archives against Verderer's own attested record and produces one queryable index
where each resource is badged by its strongest guarantee:

  * **verderer-attested** — Verderer observed this URL, so there is a self-verifying proof
    bundle: exactly-these-bytes, faithfully preserved, offline-verifiable, trusting no one.
  * **unverified** — a third-party copy exists (a real, valuable archive) but Verderer never
    observed it, so there is nothing to *prove* about its bytes. No badge.

That badge distinction is the whole point (DESIGN §1): verifiability is Verderer's
differentiator over an ordinary archive index. Each `ArchiveSource` is injected behind a
narrow port so the harvest is testable offline; the default `WaybackSource` queries the
Internet Archive CDX API politely (identifiable UA, bounded timeout, read-only). OSF /
Dataverse / Perma.cc / PEDP adapters are the same port over their metadata APIs.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

from .pipeline import Verderer

OVERLAY_SCHEMA = "verderer.overlay/v1"
USER_AGENT = "VerdererWatchdog/0.0 (+https://github.com/satchmakua/verderer) polite-overlay-harvester"


@dataclass(frozen=True, slots=True)
class OverlayCapture:
    """One third-party archive capture of a resource (normalised across sources).

    Attributes:
        source: The archive it came from: "wayback", "osf", ...
        url: The archived resource's URL.
        timestamp: The capture time, in the source's own format.
        archive_url: A link to the archived copy.
        mime: The capture's media type, when the source says.
        status: The captured response's HTTP status, when the source says.
    """

    source: str  # "wayback", "osf", ...
    url: str  # the archived resource's URL
    timestamp: str  # the capture time (source-native string)
    archive_url: str  # a link to the archived copy
    mime: str | None = None
    status: str | None = None

    def to_json(self) -> dict[str, Any]:
        """Convert the capture to the overlay index's JSON form.

        Returns:
            Its timestamp, archive link, media type and status.
        """
        return {"timestamp": self.timestamp, "archive_url": self.archive_url, "mime": self.mime, "status": self.status}


class ArchiveSource(Protocol):
    """A third-party archive to cross-reference: the overlay's port.

    Attributes:
        name: The archive's name.
    """
    name: str

    def captures(self, url: str) -> list[OverlayCapture]:
        """Find third-party captures of a resource.

        Args:
            url: The resource's address.

        Returns:
            Captures of `url`, exact or of matching resources.
        """
        ...


# --- Wayback (Internet Archive CDX) ---

CdxFetcher = Callable[[str, bool, int], list[list[str]]]


def wayback_cdx_fetch(url: str, match_prefix: bool = False, limit: int = 20) -> list[list[str]]:
    """Query the Wayback CDX API for the most recent captures of a URL.

    Read-only, polite: one GET with an identifiable UA and a bounded timeout.

    Args:
        url: The address to look up.
        match_prefix: Match every URL under it, not just the exact one.
        limit: How many distinct captures to return.

    Returns:
        The raw CDX rows (row 0 is the field header) for the **most recent** ``limit``
        distinct captures, oldest of them first.
    """
    import httpx  # imported lazily so offline tests never need the dependency

    # A negative limit asks CDX for the last N rows: a reader wants the latest captures,
    # not the first twenty from years ago.
    params = {"url": url, "output": "json", "limit": str(-abs(limit)), "collapse": "digest"}
    if match_prefix:
        params["matchType"] = "prefix"
    with httpx.Client(timeout=30.0, headers={"User-Agent": USER_AGENT}, follow_redirects=True) as client:
        response = client.get("http://web.archive.org/cdx/search/cdx", params=params)
        response.raise_for_status()
        data = response.json()
    return data if isinstance(data, list) else []


class WaybackSource:
    """The Wayback Machine as an archive source, through its CDX API; paced so it stays polite.

    Args:
        fetcher: The CDX lookup; injectable for tests.
        match_prefix: Match every URL under the queried one, not just it.
        limit: How many captures to take per URL.
        min_interval: The fewest seconds between lookups.
        clock: The monotonic clock pacing uses; injectable for tests.
        sleep: The function that waits; injectable for tests.

    Attributes:
        name: The source's name, "wayback".
    """
    name = "wayback"

    def __init__(
        self,
        fetcher: CdxFetcher = wayback_cdx_fetch,
        *,
        match_prefix: bool = False,
        limit: int = 20,
        min_interval: float = 3.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._fetch = fetcher
        self._match_prefix = match_prefix
        self.limit = limit  # published with the index, so a reader knows a full list may be truncated
        # The CDX API refuses connections from a client that queries in a burst, so lookups
        # are spaced out: a dozen sources cost under a minute, and every one gets an answer.
        self._min_interval = min_interval
        self._clock = clock
        self._sleep = sleep
        self._last: float | None = None

    def _pace(self) -> None:
        now = self._clock()
        if self._last is not None:
            wait = self._last + self._min_interval - now
            if wait > 0:
                self._sleep(wait)
                now += wait
        self._last = now

    def captures(self, url: str) -> list[OverlayCapture]:
        """Find Wayback captures of a resource, waiting out the pacing interval first.

        Ragged or truncated CDX rows are skipped, never fatal.

        Args:
            url: The resource's address.

        Returns:
            The captures.
        """
        self._pace()
        rows = self._fetch(url, self._match_prefix, self.limit)
        if not rows or len(rows) < 2:
            return []
        header = rows[0]
        idx = {name: i for i, name in enumerate(header)}
        needed = max((idx[k] for k in ("timestamp", "original", "mimetype", "statuscode") if k in idx), default=-1)
        out: list[OverlayCapture] = []
        for row in rows[1:]:
            if len(row) <= needed:
                continue  # a ragged/truncated CDX row — skip it, never abort the harvest
            ts = row[idx["timestamp"]] if "timestamp" in idx else ""
            original = row[idx["original"]] if "original" in idx else url
            out.append(
                OverlayCapture(
                    source=self.name,
                    url=original,
                    timestamp=ts,
                    archive_url=f"http://web.archive.org/web/{ts}/{original}",
                    mime=row[idx["mimetype"]] if "mimetype" in idx else None,
                    status=row[idx["statuscode"]] if "statuscode" in idx else None,
                )
            )
        return out


# --- overlay construction + badging ---


def _norm(url: str) -> str:
    """Make a lenient identity key for a URL.

    Args:
        url: The URL.

    Returns:
        A key under which `https://www.epa.gov/x/` and `http://epa.gov/x` match.
    """
    parts = urlsplit(url if "://" in url else "http://" + url)
    host = parts.netloc.lower()
    # A default port and a fully-qualified trailing dot (`www.epa.gov.`) name the same host.
    for port in (":80", ":443"):
        if host.endswith(port):
            host = host[: -len(port)]
    host = host.rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    path = parts.path.rstrip("/") or "/"
    key = host + path
    if parts.query:
        key += "?" + parts.query
    return key


def _attested_resources(verderer: Verderer) -> dict[str, dict[str, Any]]:
    """Find the *latest* attested observation leaf for each normalised URL.

    Identity, ledger index and content hash all move together to the newest leaf for that
    URL, so the advertised hash and the leaf a bundle will prove are the same observation —
    the overlay must never advertise a hash its downloadable bundle doesn't attest.

    Args:
        verderer: The watchdog.

    Returns:
        Each normalised URL mapped to its newest leaf's details.
    """
    attested: dict[str, dict[str, Any]] = {}
    for entry in verderer.log.entries():  # ledger order is append/chronological
        record = entry.record
        if record.get("schema") != "verderer.observation/v1":
            continue
        url = record.get("url", "")
        info = attested.setdefault(_norm(url), {"observations": 0})
        info["observations"] += 1
        info["url"] = url  # last-seen (latest) wins for every identity field, in lockstep
        info["target_id"] = record.get("target_id")
        info["index"] = entry.index
        info["content_hash"] = record.get("raw_bytes_hash")
        info["fetched_at"] = record.get("fetched_at")
    return attested


def build_overlay(
    verderer: Verderer, sources: list[ArchiveSource], *, query_urls: list[str] | None = None
) -> dict[str, Any]:
    """Cross-reference third-party archive captures with Verderer's attested observations.

    The result is a single `verderer.overlay/v1` index. Each resource is badged
    verderer-attested (with a proof bundle reference) or left unverified. A source may return
    captures for sibling resources (e.g. Wayback prefix matching), which appear as unverified
    rows. Every watched source gets a row, and a row whose lookup failed says so, so "no
    third-party copy" is never claimed when an archive simply did not answer.

    Args:
        verderer: The watchdog.
        sources: The archives to query.
        query_urls: The addresses to look up; defaults to the curated target URLs plus every
            address Verderer actually recorded (a source that redirects is archived under
            where it lands).

    Returns:
        The overlay index.
    """
    attested = _attested_resources(verderer)
    # Which curated target each address belongs to, so a watched source that has never been
    # recorded (or that redirects elsewhere) still reads as watched, not as a stranger.
    watched = {_norm(t.url): t.id for t in verderer.targets.values()}
    if query_urls is None:
        query_urls = []
        for url in [t.url for t in verderer.targets.values()] + [info["url"] for info in attested.values()]:
            if _norm(url) not in {_norm(q) for q in query_urls}:
                query_urls.append(url)

    resources: dict[str, dict[str, Any]] = {}
    errors: list[dict[str, str]] = []
    for query in query_urls:
        for source in sources:
            try:
                captures = source.captures(query)
            except Exception as error:
                # One archive lookup failing (a timeout, a rate limit) must not cost the whole
                # index: record it, keep going. The attested rows never depend on a third party.
                errors.append({"source": source.name, "url": query, "error": " ".join(str(error).split())[:200]})
                continue
            for capture in captures:
                key = _norm(capture.url)
                res = resources.setdefault(key, {"url": capture.url, "external": {}})
                res["external"].setdefault(capture.source, []).append(capture)
    # Include attested and watched resources even if no third-party archive surfaced them.
    for key, info in attested.items():
        resources.setdefault(key, {"url": info["url"], "external": {}})
    for target in verderer.targets.values():
        resources.setdefault(_norm(target.url), {"url": target.url, "external": {}})
    failed: dict[str, set[str]] = {}
    for failure in errors:
        failed.setdefault(_norm(failure["url"]), set()).add(failure["source"])

    limits: dict[str, int | None] = {s.name: getattr(s, "limit", None) for s in sources}
    records: list[dict[str, Any]] = []
    for key, res in resources.items():
        matched = attested.get(key)
        record: dict[str, Any] = {
            # For an attested resource, show the URL Verderer actually observed (what the
            # bundle proves), not a third party's equivalent-but-different capture URL.
            "url": matched["url"] if matched is not None else res["url"],
            "target_id": matched["target_id"] if matched is not None else watched.get(key),
            "attested": matched is not None,
            "lookup_failed": sorted(failed.get(key, ())),
            "badge": "verderer-attested" if matched is not None else None,
            "verderer": None,
            "external": [
                {"source": name, "limit": limits.get(name), "captures": [c.to_json() for c in caps]}
                for name, caps in sorted(res["external"].items())
            ],
        }
        if matched is not None:
            # The bundle is keyed on the *specific* attested leaf (its ledger index), so it
            # proves exactly the observation whose hash this row advertises.
            record["verderer"] = {
                "target_id": matched["target_id"],
                "index": matched["index"],
                "observations": matched["observations"],
                "content_hash": matched["content_hash"],
                "fetched_at": matched["fetched_at"],
                "bundle": f"bundles/{matched['index']}.json",
            }
        records.append(record)

    records.sort(key=lambda r: (not r["attested"], r["url"]))
    return {
        "schema": OVERLAY_SCHEMA,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sources": [s.name for s in sources],
        "errors": errors,
        "attested_count": sum(1 for r in records if r["attested"]),
        "resource_count": len(records),
        "resources": records,
    }


def write_overlay(
    verderer: Verderer, out_dir: Any, sources: list[ArchiveSource], *, query_urls: list[str] | None = None
) -> dict[str, Any]:
    """Build the overlay and write it with a proof bundle for every attested resource.

    Writes `overlay.json` and `bundles/<ledger index>.json`.

    Args:
        verderer: The watchdog.
        out_dir: The folder to write into.
        sources: The archives to query.
        query_urls: The addresses to look up; see `build_overlay`.

    Returns:
        A summary: `out`, `sources`, `resources`, `attested` and `bundles`.
    """
    from pathlib import Path

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    overlay = build_overlay(verderer, sources, query_urls=query_urls)
    (out / "overlay.json").write_text(json.dumps(overlay, indent=2), encoding="utf-8")

    bundles = out / "bundles"
    written = 0
    seen: set[int] = set()
    for resource in overlay["resources"]:
        verderer_info = resource.get("verderer")
        if not verderer_info or verderer_info.get("index") is None:
            continue
        index = verderer_info["index"]
        if index in seen:
            continue
        seen.add(index)
        try:
            # Prove the *specific* leaf this resource advertises, not the target's latest.
            bundle = verderer.bundle(verderer_info["target_id"], index)
        except Exception:  # a leaf that can't be bundled — skip, don't emit a broken link
            continue
        bundles.mkdir(parents=True, exist_ok=True)
        (bundles / f"{index}.json").write_text(json.dumps(bundle), encoding="utf-8")
        written += 1

    return {
        "out": str(out),
        "sources": overlay["sources"],
        "resources": overlay["resource_count"],
        "attested": overlay["attested_count"],
        "bundles": written,
    }
