"""Python front end to the Rust trust core (`verderer-ledger` / `verderer-verify`).

The cryptographic work lives in `rust/ledger-core` (a C2SP tlog-tiles Merkle log with
signed checkpoints and an offline verifier). Python owns canonicalisation and shells
out to the Rust binaries over stdio — no FFI. The binaries must be built:

    cargo build --release --manifest-path rust/Cargo.toml

This replaces the M0 `SignedLog` wholesale (see ADR-0002/0003). Same interface the
pipeline depends on: ``append`` / ``entries`` / ``verify`` / ``public_key_hex``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast


class LedgerBinaryNotFound(RuntimeError):
    """Raised when the Rust trust-core binaries have not been built."""


def _repo_root() -> Path:
    # src/verderer/ledger/core.py -> repo root
    return Path(__file__).resolve().parents[3]


def find_binary(name: str) -> Path:
    """Locate a built Rust binary of the trust kernel.

    Looks in `$VERDERER_RUST_BIN_DIR`, then `rust/target/release`, then `rust/target/debug`.

    Args:
        name: The binary's name, such as "verderer-ledger".

    Returns:
        The binary's path.

    Raises:
        LedgerBinaryNotFound: If it isn't built in any of those places.
    """
    exe = name + (".exe" if os.name == "nt" else "")
    candidates: list[Path] = []
    env = os.environ.get("VERDERER_RUST_BIN_DIR")
    if env:
        candidates.append(Path(env) / exe)
    root = _repo_root()
    candidates.append(root / "rust" / "target" / "release" / exe)
    candidates.append(root / "rust" / "target" / "debug" / exe)
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise LedgerBinaryNotFound(
        f"{name} not found — build the trust kernel: "
        "cargo build --release --manifest-path rust/Cargo.toml"
    )


def _leaf_hash(data: bytes) -> str:
    # RFC 6962 leaf hash, matching the Rust core's record_hash.
    return hashlib.sha256(b"\x00" + data).hexdigest()


def canonical(record: dict[str, Any]) -> bytes:
    """Produce the exact leaf bytes for a record — Python owns canonicalisation.

    `allow_nan=False`: a non-finite float would emit the non-standard `NaN`/`Infinity`
    tokens, which are not valid JSON and would not round-trip through the open verifier.
    Fail loud here rather than commit an unparseable leaf to the attested log.

    Args:
        record: The record to append.

    Returns:
        The canonical JSON bytes: sorted keys, compact separators, UTF-8.
    """
    return json.dumps(
        record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


@dataclass(frozen=True, slots=True)
class LeafEntry:
    """One record in the log, with its position and leaf hash.

    Attributes:
        index: The record's position in the log, from 0.
        leaf_hash: The RFC 6962 leaf hash of its canonical bytes, hex.
        record: The record.
    """
    index: int
    leaf_hash: str
    record: dict[str, Any]


def checkpoint_size(checkpoint: str) -> int:
    """Read the tree size a signed checkpoint commits to.

    It is line 2 of the C2SP note body (origin / size / root). Parsed, not trusted; the Rust
    verifier checks the signature.

    Args:
        checkpoint: The signed checkpoint.

    Returns:
        The tree size.
    """
    return int(checkpoint.splitlines()[1])


def verify_consistency_offline(
    old_checkpoint: str, new_checkpoint: str, proof: list[str], pubkey_hex: str
) -> tuple[bool, str]:
    """Verify that one checkpoint's tree extends another's, with no ledger and no live service.

    This is M13a's gossip primitive, under the *pinned* `pubkey_hex`. Standalone by design: an
    independent witness (M14c) holds no operator ledger, only the checkpoints it fetched and
    the log key it pins.

    Args:
        old_checkpoint: The earlier signed checkpoint.
        new_checkpoint: The later signed checkpoint.
        proof: The C2SP consistency proof, hex hashes.
        pubkey_hex: The log's Ed25519 public key, pinned from a trusted channel.

    Returns:
        (ok, message) from the Rust verifier.
    """
    bundle = {
        "old_checkpoint": old_checkpoint,
        "new_checkpoint": new_checkpoint,
        "proof": proof,
        "pubkey_hex": pubkey_hex,
    }
    result = subprocess.run(
        [str(find_binary("verderer-verify")), "consistency"],
        input=json.dumps(bundle).encode("utf-8"),
        capture_output=True,
    )
    return result.returncode == 0, result.stdout.decode(errors="replace").strip()


def cosign_checkpoint_offline(checkpoint: str, name: str, seed_hex: str) -> str:
    """Produce a C2SP tlog-cosignature line over a checkpoint the caller *fetched* (M14c).

    No ledger directory is needed. The format still comes from the one audited implementation
    in the Rust core; only the checkpoint's source differs.

    Args:
        checkpoint: The signed checkpoint to cosign.
        name: The witness's name.
        seed_hex: The witness's Ed25519 seed, hex.

    Returns:
        The cosignature line.

    Raises:
        RuntimeError: If the Rust core refuses to cosign.
    """
    result = subprocess.run(
        [str(find_binary("verderer-ledger")), "cosign", "--name", name, "--key-hex", seed_hex],
        input=checkpoint.encode("utf-8"),
        capture_output=True,
        encoding=None,
    )
    if result.returncode != 0:
        raise RuntimeError(f"cosign failed: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout.decode("utf-8").strip()


class Ledger:
    """The Python front end of the Rust trust core: a Merkle log in a directory.

    It owns canonicalisation and shells out to `verderer-ledger` and `verderer-verify` over
    stdio; no FFI.

    Args:
        directory: The ledger's directory; created if missing.
    """
    def __init__(self, directory: Path) -> None:
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    # --- writes (via verderer-ledger) ---

    def append(self, record: dict[str, Any]) -> LeafEntry:
        """Append a record to the log as a new signed leaf.

        Args:
            record: The record; canonicalised here.

        Returns:
            The new leaf's index and hash.

        Raises:
            RuntimeError: If `verderer-ledger` fails to append.
        """
        data = canonical(record)
        result = subprocess.run(
            [str(find_binary("verderer-ledger")), "append", "--dir", str(self.dir)],
            input=data,
            capture_output=True,
        )
        if result.returncode != 0:
            raise RuntimeError(f"verderer-ledger append failed: {result.stderr.decode(errors='replace').strip()}")
        out = json.loads(result.stdout.decode())
        return LeafEntry(index=out["index"], leaf_hash=out["leaf_hash"], record=record)

    def inclusion(self, index: int) -> dict[str, Any]:
        """Build an inclusion proof bundle for one record.

        Args:
            index: The record's position in the log.

        Returns:
            The bundle: index, leaf_hash, tree_size, proof and checkpoint.

        Raises:
            RuntimeError: If `verderer-ledger` can't build the proof.
        """
        # Decode as UTF-8 explicitly: the Rust binary emits UTF-8 (the checkpoint's
        # signature line contains a U+2014 em dash); `text=True` would use the platform
        # locale (cp1252 on Windows) and corrupt it.
        result = subprocess.run(
            [str(find_binary("verderer-ledger")), "inclusion", "--dir", str(self.dir), "--index", str(index)],
            capture_output=True,
            encoding="utf-8",
        )
        if result.returncode != 0:
            raise RuntimeError(f"verderer-ledger inclusion failed: {result.stderr.strip()}")
        return cast(dict[str, Any], json.loads(result.stdout))

    def consistency_proof(self, old_size: int, new_size: int) -> list[str]:
        """Build a C2SP consistency proof that a tree of size `new_size` extends one of size `old_size` (M13).

        Args:
            old_size: The earlier tree size.
            new_size: The later tree size.

        Returns:
            The proof, as hex hashes.

        Raises:
            RuntimeError: If `verderer-ledger` can't build the proof.
        """
        result = subprocess.run(
            [str(find_binary("verderer-ledger")), "consistency", "--dir", str(self.dir),
             "--from", str(old_size), "--to", str(new_size)],
            capture_output=True,
            encoding="utf-8",
        )
        if result.returncode != 0:
            raise RuntimeError(f"verderer-ledger consistency failed: {result.stderr.strip()}")
        return list(json.loads(result.stdout)["proof"])

    def verify_consistency(self, old_checkpoint: str, new_checkpoint: str, proof: list[str]) -> tuple[bool, str]:
        """Verify offline that one checkpoint's tree extends another's, under *this* log's key.

        The gossip primitive (M13a).

        Args:
            old_checkpoint: The earlier signed checkpoint.
            new_checkpoint: The later signed checkpoint.
            proof: The C2SP consistency proof, hex hashes.

        Returns:
            (ok, message) from the Rust verifier.
        """
        return verify_consistency_offline(old_checkpoint, new_checkpoint, proof, self.public_key_hex)

    def emit_tiles(self) -> dict[str, Any]:
        """(Re)publish all C2SP tile files for the current tree (M2c).

        Idempotent; the migration path for a ledger created before tile serving (appends publish
        tiles incrementally from then on).

        Returns:
            ``{"tiles": N, "height": 8}``.

        Raises:
            RuntimeError: If `verderer-ledger` fails to write the tiles.
        """
        result = subprocess.run(
            [str(find_binary("verderer-ledger")), "tiles", "--dir", str(self.dir)],
            capture_output=True,
            encoding="utf-8",
        )
        if result.returncode != 0:
            raise RuntimeError(f"verderer-ledger tiles failed: {result.stderr.strip()}")
        return dict(json.loads(result.stdout))

    def offline_verify_from_tiles(self, index: int) -> tuple[bool, str]:
        """Verify a record against the signed checkpoint from **published tiles alone**.

        No proof is supplied and the canonical stored-hash file is never read: the verifier
        reconstructs the inclusion proof from the `tile/` files, authenticating every tile against
        the checkpoint's signed root (M2c's acceptance property).

        Args:
            index: The record's position in the log.

        Returns:
            (ok, message) from the Rust verifier.
        """
        bundle = {
            "record_b64": self.entry_b64(index),
            "index": index,
            "checkpoint": self.signed_checkpoint(),
            "pubkey_hex": self.public_key_hex,
        }
        result = subprocess.run(
            [str(find_binary("verderer-verify")), "tiles", "--tiles", str(self.dir)],
            input=json.dumps(bundle).encode("utf-8"),
            capture_output=True,
        )
        return result.returncode == 0, result.stdout.decode(errors="replace").strip()

    def offline_verify(self, index: int) -> tuple[bool, str]:
        """Build an inclusion bundle for a record and verify it offline via `verderer-verify`.

        This is the transferable, no-live-service check (DESIGN §6.4) and the seed of the M2 proof
        bundle. The bundle is passed to the verifier as UTF-8 bytes.

        Args:
            index: The record's position in the log.

        Returns:
            (ok, message) from the Rust verifier.
        """
        incl = self.inclusion(index)
        line = (self.dir / "entries.b64").read_text(encoding="utf-8").splitlines()[index]
        bundle = {
            "record_b64": line,  # the exact stored leaf bytes, already base64
            "index": index,
            "proof": incl["proof"],
            "checkpoint": incl["checkpoint"],
            "pubkey_hex": self.public_key_hex,
        }
        result = subprocess.run(
            [str(find_binary("verderer-verify")), "inclusion"],
            input=json.dumps(bundle).encode("utf-8"),
            capture_output=True,
        )
        return result.returncode == 0, result.stdout.decode(errors="replace").strip()

    # --- reads (the entries file is the published leaf data) ---

    def entry_b64(self, index: int) -> str:
        """Return the exact stored leaf bytes for a record — what was hashed.

        Args:
            index: The record's position in the log.

        Returns:
            The bytes, base64.
        """
        return (self.dir / "entries.b64").read_text(encoding="utf-8").splitlines()[index]

    def entries(self) -> list[LeafEntry]:
        """Read every record in the log.

        Returns:
            The records with their positions and leaf hashes; empty for a new log.
        """
        path = self.dir / "entries.b64"
        if not path.exists():
            return []
        out: list[LeafEntry] = []
        for index, line in enumerate(path.read_text(encoding="utf-8").splitlines()):
            if not line.strip():
                continue
            raw = base64.b64decode(line)
            out.append(LeafEntry(index=index, leaf_hash=_leaf_hash(raw), record=json.loads(raw)))
        return out

    # --- verification (via verderer-verify, the independent verifier) ---

    def verify(self) -> tuple[bool, str]:
        """Recompute the Merkle tree and check the signed checkpoint, via `verderer-verify`.

        Returns:
            (ok, message). A missing verifier binary is (False, why).
        """
        try:
            verifier = find_binary("verderer-verify")
        except LedgerBinaryNotFound as error:
            return False, str(error)
        result = subprocess.run([str(verifier), "log", "--dir", str(self.dir)], capture_output=True, encoding="utf-8")
        return result.returncode == 0, (result.stdout or result.stderr).strip()

    def signed_checkpoint(self) -> str:
        """Return the current signed checkpoint.

        Returns:
            The checkpoint, a C2SP signed note.
        """
        return (self.dir / "checkpoint").read_text(encoding="utf-8")

    def cosign(self, name: str, seed_hex: str) -> str:
        """Produce a C2SP witness cosignature line for the current checkpoint (M8).

        Delegates to the Rust core so the exact tlog-cosignature format lives in one audited
        place.

        Args:
            name: The witness's name.
            seed_hex: The witness's Ed25519 seed, hex.

        Returns:
            The `— name base64(...)` cosignature line.

        Raises:
            RuntimeError: If the Rust core refuses to cosign.
        """
        result = subprocess.run(
            [str(find_binary("verderer-ledger")), "cosign", "--dir", str(self.dir), "--name", name, "--key-hex", seed_hex],
            capture_output=True,
            encoding="utf-8",
        )
        if result.returncode != 0:
            raise RuntimeError(f"verderer-ledger cosign failed: {result.stderr.strip()}")
        return result.stdout.strip()

    @property
    def public_key_hex(self) -> str:
        """The log's Ed25519 public key, hex; "" before the log has a key."""
        path = self.dir / "key.json"
        if path.exists():
            return str(json.loads(path.read_text(encoding="utf-8"))["public_hex"])
        return ""
