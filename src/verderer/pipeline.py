"""The observation pipeline — the application service that wires the ports together.

    collect → store bytes → diff vs. the previous observation → append leaves

The trust-core writes (store + ledger) stay free of the differ's heuristics; diff
records are appended as their own leaves *alongside* the observation.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .anchors import Anchorer, anchored_hash
from .collectors.base import Capture, Collector
from .collectors.render import RenderCollector, playwright_engine
from .collectors.static import StaticCollector, httpx_fetcher
from .config import Target
from .differ.dataset import dataset_diff
from .differ.embedding import Embedder, embedding_triage
from .differ.normalize import normalize_for_diff
from .differ.numeric import numeric_watch
from .differ.status import (
    DIFFERS_FROM_LAST_SERVED,
    NO_EARLIER_VERSION,
    SAME_AS_LAST_SERVED,
    is_served,
    status_watch,
)
from .differ.structure import structure_watch, table_numeric_watch
from .differ.termwatch import term_watch
from .ledger.core import Ledger, checkpoint_size
from .models import DiffRecord, DiffType, Observation
from .politeness import CollectionSkipped, NotModified, PolitenessPolicy
from .store import BlobStore
from .witness import Witness


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# Checkpoint parsing lives with the ledger (an independent witness needs it without a
# pipeline); re-exported here so existing callers keep importing it from this module.
_checkpoint_size = checkpoint_size


def _same_content(previous: Observation, observation: Observation) -> bool:
    """Report whether an observation is byte-for-byte identical to the last one.

    The attested artifact bytes, the HTTP status, and (render collector) the captured-requests
    manifest must all match. Used to suppress re-logging an unchanged observation when a
    conditional GET could not (no validator), so a continuously-running ledger doesn't grow
    without change. A status flip (200→451/404) or a captured-requests change is *not*
    identical and is logged.

    Args:
        previous: The last attested observation.
        observation: The new one.

    Returns:
        True when nothing attested would differ.
    """
    return (
        previous.http_status == observation.http_status
        and previous.raw_bytes_hash == observation.raw_bytes_hash
        and previous.captured_requests_hash == observation.captured_requests_hash
    )


@dataclass(frozen=True, slots=True)
class ObserveResult:
    """The outcome of one ``observe`` call.

    ``status`` distinguishes a new attested observation (``observed``) from a polite no-op —
    ``unchanged`` (a conditional-GET ``304``, or byte-identical content) or ``skipped``
    (robots.txt disallowed the URL).

    Attributes:
        observation: The attested observation; None for the no-op outcomes (nothing was
            fetched or logged).
        diffs: The differ's findings against the previous observation.
        is_first: True for a target's first observation (its baseline).
        status: "observed", "unchanged" or "skipped".
        reason: Why it was a no-op, for the no-op outcomes.
    """

    observation: Observation | None
    diffs: list[DiffRecord]
    is_first: bool
    status: str = "observed"  # "observed" | "unchanged" | "skipped"
    reason: str = ""


class Verderer:
    """The application service: collect, store, diff and append, for the curated targets.

    Args:
        data_dir: Where blobs and the ledger live.
        targets: The curated targets by id.
        terms: The L1 term-watch dictionary.
        collector: One collector for every target, overriding the registry; for tests.
        collectors: Collectors by type; defaults to the polite static and render collectors.
        embedder: An L3 embedder, to enable embedding triage.
        politeness: The politeness policy; the default collectors get one by construction.
        store: The blob store; defaults to a filesystem store under `data_dir`.
    """
    def __init__(
        self,
        data_dir: Path,
        *,
        targets: dict[str, Target],
        terms: list[str],
        collector: Collector | None = None,
        collectors: dict[str, Collector] | None = None,
        embedder: Embedder | None = None,
        politeness: PolitenessPolicy | None = None,
        store: BlobStore | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        # The blob store is a port (M14a): dev = filesystem, prod = any S3-compatible bucket.
        # Injected wins; otherwise the environment selects (see store_s3.store_from_env), so
        # switching Verderer to R2/B2/S3 is config, never a code change.
        if store is not None:
            self.store: BlobStore = store
        else:
            from .store_s3 import store_from_env

            self.store = store_from_env(self.data_dir)
        self.log = Ledger(self.data_dir / "ledger")
        self.targets = targets
        self.terms = terms
        # Optional L3 (embedding triage): when provided, it interprets a text change that
        # L1/L2 didn't explain; when absent, the pipeline keeps the coarse ContentEdit
        # fallback. A best-effort reviewer signal, never in a leaf.
        self.embedder = embedder
        # `collector` forces one collector for every target (tests, single-collector runs);
        # otherwise dispatch on `target.collector` against a registry keyed by type name.
        self._forced_collector = collector
        self.politeness: PolitenessPolicy | None = politeness
        if collector is None and collectors is None:
            # Default (production) collectors are polite by construction (M9): one shared
            # policy coordinates robots.txt, per-host rate-limiting/backoff, and
            # conditional GET across the static + render seams, persisting validators under
            # the data dir. Injected collectors opt in explicitly (or stay bare for tests).
            if self.politeness is None:
                self.politeness = PolitenessPolicy(state_path=self.data_dir / "politeness-state.json")
            self.collectors: dict[str, Collector] = {
                "static": StaticCollector(fetcher=self.politeness.fetcher(httpx_fetcher)),
                "render": RenderCollector(engine=self.politeness.engine(playwright_engine)),
            }
        else:
            self.collectors = collectors or {}

    def _collector_for(self, target: Target) -> Collector:
        if self._forced_collector is not None:
            return self._forced_collector
        try:
            return self.collectors[target.collector]
        except KeyError:
            raise ValueError(
                f"target {target.id} wants collector {target.collector!r}, "
                f"which is not registered ({sorted(self.collectors)})"
            ) from None

    def _latest_observation_for(self, target_id: str, *, served_only: bool = False) -> Observation | None:
        """Find a target's most recent attested observation.

        Args:
            target_id: The target.
            served_only: Only count observations whose response actually carried the resource
                (a 2xx): the version a reappearing resource is compared against.

        Returns:
            The observation, or None when there is none.
        """
        latest: dict[str, Any] | None = None
        for entry in self.log.entries():
            record = entry.record
            if record.get("schema") != "verderer.observation/v1" or record.get("target_id") != target_id:
                continue
            if served_only and not is_served(int(record.get("http_status") or 0)):
                continue
            latest = record
        return Observation.from_record(latest) if latest is not None else None

    def observe(self, target_id: str) -> ObserveResult:
        """Observe one target: fetch it politely, store it, diff it and append a signed leaf.

        A byte-identical re-observation, or a conditional-GET ``304``, logs nothing.

        Args:
            target_id: The target to observe.

        Returns:
            The outcome: "observed" with the new observation and its diffs, or a polite no-op.

        Raises:
            RuntimeError: If a conditional GET returns ``304`` for a target with no baseline (a
                stale validator), which must never pass as "unchanged".
        """
        target = self.targets[target_id]
        previous = self._latest_observation_for(target_id)
        is_first = previous is None
        if is_first and self.politeness is not None:
            # No attested baseline for this target yet: force an unconditional fetch so a
            # stale or cross-target conditional validator cannot produce a spurious 304 that
            # silently suppresses the baseline. (Validators are URL-keyed courtesy state; the
            # ledger baseline is target-keyed — this reconciles the two.)
            self.politeness.forget(target.url)
        try:
            collected = self._collector_for(target).collect(target)
        except NotModified:
            # Conditional GET said 304: the bytes match the last observation, so there is
            # nothing new to attest. A polite no-op — no leaf, no diff.
            if is_first:
                # A 304 with no baseline is a validator/ledger desync the pipeline could not
                # pre-empt (e.g. an injected collector whose policy the pipeline does not
                # own). Never record it as a clean "unchanged" — that would be a silent
                # missing baseline, the exact blind spot a watchdog must not have. Fail loud.
                raise RuntimeError(
                    f"conditional GET returned 304 for {target_id} but no baseline observation "
                    f"exists (stale validator); clear verderer-data/politeness-state.json and re-observe"
                ) from None
            return ObserveResult(
                observation=None, diffs=[], is_first=False, status="unchanged", reason="304 Not Modified"
            )
        except CollectionSkipped as skip:
            # robots.txt disallowed this URL for our UA — we never fetched it.
            return ObserveResult(
                observation=None, diffs=[], is_first=is_first, status="skipped", reason=str(skip)
            )
        observation, body = collected.observation, collected.body
        if previous is not None and _same_content(previous, observation):
            # Byte-identical to this target's last attested observation, but the conditional
            # GET couldn't spare the fetch (the response carried no validator — a 404, or a
            # server that sends no ETag). Nothing new to attest: the existing leaf already
            # commits to exactly these bytes+status, the blob is already stored, and
            # re-logging identical leaves every scheduler cycle would bloat the ledger
            # without adding evidence. Freshness (that we re-checked) lives in the scheduler
            # state, not the ledger — the same outcome as a 304.
            return ObserveResult(
                observation=None, diffs=[], is_first=False, status="unchanged",
                reason="content identical to last observation",
            )
        self.store.put(body)
        # Store any side artifacts (a render collector's captured API/data calls). They
        # are already referenced by hash in the observation record; storing them makes
        # those references resolvable and independently verifiable.
        for artifact in collected.side_artifacts:
            self.store.put(artifact)

        # Archive the fetch as a standards WARC (M11): a faithful, interoperable capture of
        # the request + response, stored content-addressed and attested in the leaf via
        # warc_record_hash — so the raw artifact is recoverable from a WARC any archive
        # replays. Built after the dedup check (which never sees warc_record_hash), so a
        # byte-identical re-observation never builds or stores a redundant WARC.
        if collected.capture is not None:
            observation = self._archive_warc(observation, body, collected.capture)

        diffs: list[DiffRecord] = []
        if previous is not None:
            diffs = self._diff(target, previous, observation, body)

        # The attested observation is logged first, then its interpretation.
        self.log.append(observation.to_record())
        for diff in diffs:
            self.log.append(diff.to_record())

        return ObserveResult(observation=observation, diffs=diffs, is_first=is_first, status="observed")

    def _archive_warc(self, observation: Observation, body: bytes, capture: Capture) -> Observation:
        """Build the WARC for this observation, store it content-addressed, and attach its hash.

        The WARC's archived payload hashes to ``raw_bytes_hash`` (the same bytes), so the
        artifact is recoverable from the WARC.

        Best-effort: WARC is an interop/archival feature *layered on* the trust core, never a
        prerequisite for it. If archiving fails (e.g. a pathological URL warcio can't encode), the
        observation is still attested — just without a ``warc_record_hash`` — rather than losing
        the observation entirely (which, under the M10 scheduler, would retry-loop the target
        forever and blind the watchdog to it).

        Args:
            observation: The observation to archive.
            body: Its artifact bytes.
            capture: What the collector saw on the wire.

        Returns:
            The observation carrying its ``warc_record_hash``, or unchanged if archiving failed.
        """
        from .warc import build_warc  # lazy: warcio only loads when actually archiving

        try:
            warc_bytes = build_warc(
                target_uri=capture.target_uri,
                fetched_at=capture.fetched_at,
                payload=body,
                record_type=capture.record_type,
                status=capture.status,
                response_headers=capture.response_headers,
                content_type=capture.content_type,
            )
        except Exception:
            return observation  # attest without a WARC rather than dropping the observation
        warc_hash = self.store.put(warc_bytes)
        return replace(observation, warc_record_hash=warc_hash)

    def _diff(
        self, target: Target, previous: Observation, observation: Observation, body: bytes
    ) -> list[DiffRecord]:
        """Interpret the transition ``previous`` -> ``observation`` (DESIGN §6.2).

        Availability first (the status watch): an error response's body is the server's error
        page, not the resource's content, so the content layers only ever compare two responses
        that were both *served*. A resource that comes back is compared with the last version that
        was served — whether it returned altered is exactly what a reappearance raises.

        Args:
            target: The target.
            previous: The earlier observation.
            observation: The new observation.
            body: The new observation's artifact bytes.

        Returns:
            The diff records from every layer that applies.
        """
        now = _utc_now()
        was_served, now_served = is_served(previous.http_status), is_served(observation.http_status)
        if was_served and now_served:
            diffs = status_watch(previous, observation, detected_at=now)  # a final-URL change, if any
            if previous.raw_bytes_hash != observation.raw_bytes_hash:
                prev_body = self.store.get(previous.raw_bytes_hash)
                diffs += self._content_diff(target, previous, prev_body, observation, body, now)
            return diffs

        baseline: Observation | None = None
        versus: str | None = None
        if now_served:
            baseline = self._latest_observation_for(target.id, served_only=True)
            if baseline is None:
                versus = NO_EARLIER_VERSION
            elif baseline.raw_bytes_hash == observation.raw_bytes_hash:
                versus = SAME_AS_LAST_SERVED
            else:
                versus = DIFFERS_FROM_LAST_SERVED
        diffs = status_watch(previous, observation, detected_at=now, versus_last_served=versus)
        if baseline is not None and versus == DIFFERS_FROM_LAST_SERVED:
            try:
                baseline_body: bytes | None = self.store.get(baseline.raw_bytes_hash)
            except Exception:
                # The earlier version's bytes can't be read back (the store is a port; every
                # backend fails differently). The reappearance is still recorded — it just
                # isn't itemised — rather than losing the observation to a retry loop.
                baseline_body = None
            if baseline_body is not None:
                diffs += self._content_diff(target, baseline, baseline_body, observation, body, now)
        return diffs

    def _content_diff(
        self,
        target: Target,
        previous: Observation,
        prev_body: bytes,
        observation: Observation,
        body: bytes,
        now: str,
    ) -> list[DiffRecord]:
        """Run the content layers over two responses that both carried the resource.

        Args:
            target: The target.
            previous: The earlier observation.
            prev_body: Its artifact bytes.
            observation: The new observation.
            body: Its artifact bytes.
            now: When the change was detected, RFC 3339 UTC.

        Returns:
            The diff records from the dataset or page layers, as the target's kind decides.
        """
        if target.kind == "dataset":
            # L4 — tabular schema + distributional diff over the raw bytes.
            return dataset_diff(
                prev_body,
                body,
                target_id=observation.target_id,
                detected_at=now,
                from_hash=previous.raw_bytes_hash,
                to_hash=observation.raw_bytes_hash,
            )
        # M12: normalize AND noise-suppress (timestamps/nonces/session ids) before diffing, so
        # a re-render that changed nothing meaningful doesn't false-fire. Attested bytes untouched.
        prev_text = normalize_for_diff(prev_body)
        curr_text = normalize_for_diff(body)
        diffs = term_watch(
            prev_text,
            curr_text,
            self.terms,
            target_id=observation.target_id,
            detected_at=now,
            from_hash=previous.raw_bytes_hash,
            to_hash=observation.raw_bytes_hash,
        )
        diffs += numeric_watch(
            prev_text,
            curr_text,
            target_id=observation.target_id,
            detected_at=now,
            from_hash=previous.raw_bytes_hash,
            to_hash=observation.raw_bytes_hash,
        )
        # L2 for tables: a limit in a table cell is named by its row and column, so the
        # flat-text watch above cannot tell it is regulatory. Runs alongside it, de-duplicated.
        diffs += table_numeric_watch(
            prev_body,
            body,
            target_id=observation.target_id,
            detected_at=now,
            from_hash=previous.raw_bytes_hash,
            to_hash=observation.raw_bytes_hash,
            already=frozenset(
                (str(d.evidence.get("from", "")).lower(), str(d.evidence.get("to", "")).lower())
                for d in diffs
                if d.diff_type == DiffType.NumericThresholdChange
            ),
        )
        if not diffs and prev_text != curr_text:
            # M12: localise the change to the block it happened in (a table cell, a heading,
            # a list item) — in place of the coarse floor — when the semantic layers didn't
            # itemise it. Declines (returns []) if the change is too broad to localise.
            diffs += structure_watch(
                prev_body,
                body,
                target_id=observation.target_id,
                detected_at=now,
                from_hash=previous.raw_bytes_hash,
                to_hash=observation.raw_bytes_hash,
            )
            if not diffs and self.embedder is not None:
                # L3 ranks reworded passages for review; it inspects only added/reworded
                # passages, so it can be silent on a pure deletion or a change confined to
                # very short sentences.
                diffs += embedding_triage(
                    prev_text,
                    curr_text,
                    self.embedder,
                    target_id=observation.target_id,
                    detected_at=now,
                    from_hash=previous.raw_bytes_hash,
                    to_hash=observation.raw_bytes_hash,
                )
            if not diffs:
                # Floor: a normalised text change that no layer itemised must still be
                # flagged, never dropped — enabling L3 must not lose signal L0 would catch.
                diffs.append(
                    DiffRecord(
                        target_id=observation.target_id,
                        from_observation_hash=previous.raw_bytes_hash,
                        to_observation_hash=observation.raw_bytes_hash,
                        detected_at=now,
                        diff_type=DiffType.ContentEdit,
                        severity="Medium",
                        layer="L0-normalize",
                        evidence={"note": "normalised content changed; no watched term moved"},
                    )
                )
        return diffs

    def timeline(self) -> list[dict[str, Any]]:
        """List every record in the ledger: observations and diffs, oldest first.

        Returns:
            The records.
        """
        return [entry.record for entry in self.log.entries()]

    def gossip_bundle(self, old_checkpoint: str) -> dict[str, Any]:
        """Build a `verderer.consistency/v1` bundle proving the log grew from a client's checkpoint (M13).

        It carries both signed checkpoints and a C2SP consistency proof, so
        `verderer-verify consistency` confirms — offline — that the log never forked, shrank, or
        rewrote history between them.

        Args:
            old_checkpoint: The client's earlier signed checkpoint.

        Returns:
            The self-contained bundle.
        """
        new_checkpoint = self.log.signed_checkpoint()
        old_size = _checkpoint_size(old_checkpoint)
        new_size = _checkpoint_size(new_checkpoint)
        proof = self.log.consistency_proof(old_size, new_size)
        return {
            "schema": "verderer.consistency/v1",
            "origin": "verderer.watchdog/m1-log",
            "from": old_size,
            "to": new_size,
            "old_checkpoint": old_checkpoint,
            "new_checkpoint": new_checkpoint,
            "proof": proof,
            "pubkey_hex": self.log.public_key_hex,
        }

    def _anchors_dir(self) -> Path:
        return self.data_dir / "ledger" / "anchors"

    def anchor(self, anchorer: Anchorer) -> dict[str, Any]:
        """Anchor the current signed checkpoint with a TSA and store the token (M2b).

        Anchor *after* logging observations: the token commits to the current checkpoint, so a
        bundle for a leaf includes the anchor only when its checkpoint still matches.

        Args:
            anchorer: The TSA to use.

        Returns:
            The TSA's name, the anchored hash and the token's size.
        """
        checkpoint = self.log.signed_checkpoint()
        digest = anchored_hash(checkpoint)
        token = anchorer.anchor(digest)
        adir = self._anchors_dir()
        adir.mkdir(parents=True, exist_ok=True)
        (adir / f"{digest.hex()}.{anchorer.name}.der").write_bytes(token)
        # Stash a self-hosted root to pin when verifying (real TSA roots ship in the verifier).
        root = anchorer.root_pem()
        if root:
            (self.data_dir / "ledger" / f"{anchorer.name}-root.pem").write_text(root, encoding="utf-8")
        return {"tsa": anchorer.name, "anchored_hash": digest.hex(), "token_bytes": len(token)}

    def anchored_by(self) -> list[str]:
        """List the authorities whose anchors over the *current* checkpoint are on file.

        The operator's account of what it holds, not a verification: a verifier checks each
        token itself.

        Returns:
            The TSA names, plus ``"ots"`` when an OpenTimestamps proof is on file.
        """
        if not self.log.entries():
            return []
        digest = anchored_hash(self.log.signed_checkpoint()).hex()
        adir = self._anchors_dir()
        if not adir.exists():
            return []
        names = sorted(path.name[len(digest) + 1 : -4] for path in adir.glob(f"{digest}.*.der"))
        if (adir / f"{digest}.ots.json").exists():
            names.append("ots")
        return names

    def store_ots_anchor(self, ots_bytes: bytes, headers: dict[int, bytes]) -> dict[str, Any]:
        """Attach a Bitcoin-confirmed OpenTimestamps proof to the current checkpoint (M13b).

        Stored as `{digest}.ots.json` beside the RFC 3161 tokens; `_anchors_for` then rides it into
        any bundle for a leaf whose checkpoint still matches. Verified before it is stored.

        Args:
            ots_bytes: The `.ots` proof; it must commit to the current checkpoint's digest.
            headers: Each attested Bitcoin block height mapped to its raw 80-byte header.

        Returns:
            The anchored hash and the verifier's message.

        Raises:
            ValueError: If the proof doesn't verify against the current checkpoint, so a bundle
                can never advertise an anchor for different bytes.
        """
        from .anchors import verify_ots_offline

        checkpoint = self.log.signed_checkpoint()
        digest = anchored_hash(checkpoint)
        ok, message = verify_ots_offline(checkpoint, ots_bytes, headers)
        if not ok:
            raise ValueError(f"refusing to store an OTS proof that does not verify: {message}")
        adir = self._anchors_dir()
        adir.mkdir(parents=True, exist_ok=True)
        payload = {
            "proof_b64": base64.b64encode(ots_bytes).decode(),
            "headers": {str(h): hdr.hex() for h, hdr in headers.items()},
        }
        (adir / f"{digest.hex()}.ots.json").write_text(json.dumps(payload), encoding="utf-8")
        return {"anchored_hash": digest.hex(), "message": message}

    def _cosignatures_dir(self) -> Path:
        return self.data_dir / "ledger" / "cosignatures"

    def cosign(self, witness: Witness) -> dict[str, Any]:
        """Have `witness` co-sign the current checkpoint and store the cosignature (M8).

        Like anchoring, cosign *after* logging: the cosignature covers the current checkpoint, so
        a bundle for a leaf carries it only while that checkpoint matches. Cosignatures are keyed
        by the checkpoint digest; one per witness name (latest wins).

        Args:
            witness: The witness, with its name and key.

        Returns:
            The witness, the checkpoint's hash and how many cosignatures it now has.
        """
        line = self.log.cosign(witness.name, witness.seed_hex)
        return self.ingest_cosignature(line, witness.name)

    def ingest_cosignature(self, line: str, name: str, *, covers: str | None = None) -> dict[str, Any]:
        """Record a cosignature line for the current checkpoint, so proof bundles carry it.

        This is how an **independently-run** witness's vouch reaches a bundle (M14c): the witness
        (a separate party, its own key, its own memory of the log) verifies the published
        checkpoint and hands back a C2SP line; the operator only files it. The operator never
        holds the witness's key — which is exactly why a quorum is worth something. Keyed by
        checkpoint digest; one entry per witness name (latest wins).

        Args:
            line: The C2SP cosignature line.
            name: The witness's name.
            covers: The checkpoint the line was actually made over, as the witness reports it.

        Returns:
            The witness, the checkpoint's hash and how many cosignatures it now has.

        Raises:
            ValueError: If `covers` isn't the current checkpoint: a cosignature only means
                anything about the checkpoint it was made over, and filing a stale one would
                produce a bundle whose quorum can never hold. Re-witness the current checkpoint
                instead.
        """
        checkpoint = self.log.signed_checkpoint()
        if covers is not None and covers.strip() != checkpoint.strip():
            raise ValueError(
                f"cosignature covers tree size {checkpoint_size(covers)} but the log is now at "
                f"size {checkpoint_size(checkpoint)} — re-witness the current checkpoint"
            )
        digest = anchored_hash(checkpoint).hex()
        cdir = self._cosignatures_dir()
        cdir.mkdir(parents=True, exist_ok=True)
        path = cdir / f"{digest}.txt"
        lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        lines = [entry for entry in lines if not entry.startswith(f"— {name} ")]
        lines.append(line.strip())
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return {"witness": name, "checkpoint_hash": digest, "cosignatures": len(lines)}

    def _cosignatures_for(self, checkpoint: str) -> list[str]:
        path = self._cosignatures_dir() / f"{anchored_hash(checkpoint).hex()}.txt"
        if not path.exists():
            return []
        return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def _anchors_for(self, checkpoint: str) -> list[dict[str, Any]]:
        digest = anchored_hash(checkpoint).hex()
        adir = self._anchors_dir()
        if not adir.exists():
            return []
        anchors: list[dict[str, Any]] = []
        for path in sorted(adir.glob(f"{digest}.*.der")):
            tsa_name = path.name[len(digest) + 1 : -4]
            anchors.append(
                {
                    "type": "rfc3161",
                    "anchored_hash": digest,
                    "tsa_name": tsa_name,
                    "token": base64.b64encode(path.read_bytes()).decode(),
                }
            )
        # OpenTimestamps / Bitcoin anchors (M13b), stored as `{digest}.ots.json`.
        ots_path = adir / f"{digest}.ots.json"
        if ots_path.exists():
            stored = json.loads(ots_path.read_text(encoding="utf-8"))
            anchors.append(
                {
                    "type": "ots",
                    "anchored_hash": digest,
                    "proof": stored["proof_b64"],
                    "headers": stored["headers"],
                }
            )
        return anchors

    def bundle(self, target_id: str, index: int | None = None) -> dict[str, Any]:
        """Assemble a self-verifying `verderer.proofbundle/v1` for an observation (DESIGN §6.4).

        It packages the observation record, the raw response bytes (the artifact), the Merkle
        inclusion proof, and the signed checkpoint + pinned public key, plus any anchors and
        cosignatures over that checkpoint. The bundle verifies offline via `verderer-verify
        bundle` — trusting neither the source nor Verderer.

        Args:
            target_id: The target.
            index: A ledger index to bundle; defaults to the target's latest observation.

        Returns:
            The bundle.

        Raises:
            ValueError: If the target has no observation, or the index isn't one of its
                observations.
        """
        observations = [
            entry
            for entry in self.log.entries()
            if entry.record.get("schema") == "verderer.observation/v1"
            and entry.record.get("target_id") == target_id
        ]
        if not observations:
            raise ValueError(f"no observation logged for target {target_id}")
        if index is None:
            leaf = observations[-1]
        else:
            match = next((e for e in observations if e.index == index), None)
            if match is None:
                raise ValueError(f"ledger index {index} is not an observation of {target_id}")
            leaf = match

        incl = self.log.inclusion(leaf.index)
        raw_hash = leaf.record["raw_bytes_hash"]
        raw_bytes = self.store.get(raw_hash)
        return {
            "schema": "verderer.proofbundle/v1",
            "origin": "verderer.watchdog/m1-log",
            "observation": leaf.record,
            "artifacts": [
                {
                    "hash": raw_hash,
                    "media_type": "application/octet-stream",
                    "bytes_b64": base64.b64encode(raw_bytes).decode(),
                }
            ],
            "leaf": {"index": leaf.index, "record_b64": self.log.entry_b64(leaf.index), "leaf_hash": incl["leaf_hash"]},
            "inclusion_proof": {"tree_size": incl["tree_size"], "proof": incl["proof"]},
            "checkpoint": incl["checkpoint"],
            "pubkey_hex": self.log.public_key_hex,
            "anchors": self._anchors_for(incl["checkpoint"]),
            "cosignatures": self._cosignatures_for(incl["checkpoint"]),
        }
