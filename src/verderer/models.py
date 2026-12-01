"""The records that become ledger leaves (DESIGN §6.1).

Both ``Observation`` (a faithful, attested record) and ``DiffRecord`` (the differ's
best-effort interpretation) are logged. The interpretation is timestamped and
tamper-evident, but explicitly labelled best-effort and stored *alongside*, never
inside, the attested observation. Re-classification appends a new record; nothing is
ever mutated.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, fields
from enum import StrEnum
from typing import Any, Literal

Severity = Literal["Info", "Low", "Medium", "High"]


@dataclass(frozen=True, slots=True)
class Observation:
    """One faithful fetch. Hashes reference blobs in the store; bytes are never inline.

    Attributes:
        target_id: The target observed.
        url: The final URL fetched.
        collector_type: The collector that fetched it.
        collector_version: That collector's version.
        fetched_at: When it was fetched, RFC 3339 UTC, by the collector's clock.
        http_status: The response's HTTP status.
        raw_bytes_hash: The multihash of the response body.
        response_headers_hash: The multihash of the canonically serialised headers.
        schema: The record's schema, "verderer.observation/v1".
        rendered_dom_hash: For the render collector, the post-JS DOM's multihash.
        captured_requests_hash: For the render collector, the multihash of the manifest of
            the page's own data calls.
        tls_cert_chain_hash: The multihash of the server's TLS certificate chain, when kept.
        warc_record_hash: The multihash of the stored WARC (M11), when archived.
    """

    target_id: str
    url: str
    collector_type: str
    collector_version: str
    fetched_at: str  # RFC3339 UTC, collector wall clock
    http_status: int
    raw_bytes_hash: str  # multihash of the response body
    response_headers_hash: str  # multihash of canonically-serialised headers
    schema: str = "verderer.observation/v1"
    rendered_dom_hash: str | None = None  # render collector: the post-JS DOM
    captured_requests_hash: str | None = None  # render collector: manifest of the page's own API/data calls
    tls_cert_chain_hash: str | None = None
    warc_record_hash: str | None = None

    def to_record(self) -> dict[str, Any]:
        """Convert the observation to the record a ledger leaf holds.

        Returns:
            The observation's fields.
        """
        return asdict(self)

    @classmethod
    def from_record(cls, rec: dict[str, Any]) -> Observation:
        """Rebuild an observation from a ledger record, ignoring fields this version doesn't know.

        Args:
            rec: The record.

        Returns:
            The observation.
        """
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in rec.items() if k in names})


class DiffType(StrEnum):
    """The kinds of change the differ reports (DESIGN §6.1).

    Attributes:
        Deletion: The resource stopped being served.
        TermSubstitution: A watched term appeared, disappeared or changed count.
        NumericThresholdChange: A regulatory number changed.
        SchemaChange: A dataset's columns or variables changed.
        DistributionalShift: A dataset column's summary statistics moved.
        MetadataChange: The final URL or a refusal changed.
        ContentEdit: Content changed in a way the other layers don't name.
        Reappearance: The resource is served again.
        CosmeticOnly: Only presentation changed.
    """
    Deletion = "Deletion"
    TermSubstitution = "TermSubstitution"
    NumericThresholdChange = "NumericThresholdChange"
    SchemaChange = "SchemaChange"
    DistributionalShift = "DistributionalShift"
    MetadataChange = "MetadataChange"
    ContentEdit = "ContentEdit"
    Reappearance = "Reappearance"
    CosmeticOnly = "CosmeticOnly"


@dataclass(frozen=True, slots=True)
class DiffRecord:
    """The differ's classified, severity-scored interpretation of a change.

    Stored beside the attested record, never inside a ledger leaf as if it were attested.

    Attributes:
        target_id: The target that changed.
        from_observation_hash: The earlier observation's hash, or None.
        to_observation_hash: The current observation's hash.
        detected_at: When the change was detected, RFC 3339 UTC.
        diff_type: What kind of change it is.
        severity: "Info", "Low", "Medium" or "High".
        layer: The differ layer that found it, such as "L2-numeric".
        evidence: What the layer saw, for a reviewer.
        schema: The record's schema, "verderer.diff/v1".
    """

    target_id: str
    from_observation_hash: str | None
    to_observation_hash: str
    detected_at: str
    diff_type: DiffType
    severity: Severity
    layer: str
    evidence: dict[str, Any]
    schema: str = "verderer.diff/v1"

    def to_record(self) -> dict[str, Any]:
        """Convert the diff to its stored record, with the type as a plain string.

        Returns:
            The diff's fields.
        """
        rec = asdict(self)
        rec["diff_type"] = str(self.diff_type)  # plain str for stable JSON
        return rec
