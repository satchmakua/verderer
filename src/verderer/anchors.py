"""External anchoring (DESIGN §6.3, M2b): bind a signed checkpoint to a time.

The binding is an RFC 3161 timestamp token, verifiable offline by the Rust
`verderer-verify`.

**Honesty (M2b-1).** This ships a *self-hosted* dev TSA — an RFC 3161 responder backed
by openssl, whose key Verderer generates and holds in the gitignored data dir. It proves
the mechanism (and verifies offline end to end), but a self-hosted TSA is **not** an
independent anchor: Verderer could forge its own timestamps, so it is no defence against
Adversary B. Independent third-party TSAs (DigiCert / FreeTSA, over HTTP) are M2b-2. An
anchor's time bound is only as trustworthy as the pinned TSA — do not overclaim.

Anchorers are a port (like collectors): injectable, so tests and future TSAs slot in.
"""

from __future__ import annotations

import hashlib
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Protocol

# Independent, unauthenticated third-party TSAs (M2b-2). The DigiCert + FreeTSA roots
# ship pinned in the Rust verifier, so their anchors verify with no `--root`.
KNOWN_TSAS: dict[str, str] = {
    "digicert": "http://timestamp.digicert.com",
    "freetsa": "https://freetsa.org/tsr",
    "sectigo": "http://timestamp.sectigo.com",
}


class AnchorError(RuntimeError):
    """Raised when a timestamp can't be obtained or a TSA can't be set up."""
    pass


def _openssl() -> str:
    exe = shutil.which("openssl")
    if not exe:
        raise AnchorError("openssl not found on PATH (needed to build/parse RFC 3161 tokens)")
    return exe


def _run_openssl(openssl: str, *args: str) -> None:
    result = subprocess.run([openssl, *args], capture_output=True)
    if result.returncode != 0:
        raise AnchorError(f"openssl {args[0]} failed: {result.stderr.decode(errors='replace').strip()}")


class Anchorer(Protocol):
    """A source of RFC 3161 timestamp tokens: the anchoring port.

    Attributes:
        name: The anchorer's name, recorded with each anchor ("dev", "digicert", ...).
    """
    name: str

    def anchor(self, digest: bytes) -> bytes:
        """Get a timestamp token committing to `digest`.

        Args:
            digest: The SHA-256 to timestamp, from `anchored_hash`.

        Returns:
            A raw RFC 3161 TimeStampToken, DER-encoded.
        """
        ...

    def root_pem(self) -> str:
        """Return the TSA root certificate to pin when verifying this anchorer's tokens.

        Returns:
            The root in PEM form, or "" when the verifier already pins it.
        """
        ...


def anchored_hash(checkpoint: str) -> bytes:
    """Compute the bytes an anchor commits to.

    Args:
        checkpoint: The signed-checkpoint text.

    Returns:
        Its SHA-256 digest.
    """
    return hashlib.sha256(checkpoint.encode("utf-8")).digest()


def build_ots_anchor(ots_bytes: bytes, headers: dict[int, bytes]) -> dict[str, Any]:
    """Assemble an OpenTimestamps `anchors` entry (M13b) for a proof bundle.

    The headers let the anchor verify **offline**: the verifier never needs to reach a
    Bitcoin node. The differ/interpretation boundary is untouched — this is a time anchor
    over already-attested bytes, not a heuristic.

    Args:
        ots_bytes: A `.ots` proof over the checkpoint's SHA-256.
        headers: Each attested Bitcoin block height mapped to its raw 80-byte header.

    Returns:
        The anchor entry, with the proof and headers hex-encoded.
    """
    import base64

    return {
        "type": "ots",
        "proof": base64.b64encode(ots_bytes).decode(),
        "headers": {str(height): header.hex() for height, header in headers.items()},
    }


def verify_ots_offline(checkpoint: str, ots_bytes: bytes, headers: dict[int, bytes]) -> tuple[bool, str]:
    """Verify an OTS anchor over `checkpoint` offline via the Rust `verderer-verify ots`.

    Args:
        checkpoint: The signed-checkpoint text the proof commits to.
        ots_bytes: The `.ots` proof.
        headers: Each attested Bitcoin block height mapped to its raw 80-byte header.

    Returns:
        (verified, message). `verified` is True only when a Bitcoin-confirmed bound is
        proven; a real-but-unbounded proof (pending, or a block whose header isn't carried)
        is (False, "UNVERIFIED ...") — not tamper. A corrupt or mismatched proof is
        (False, "INVALID ...").
    """
    import base64
    import json

    from .ledger.core import find_binary

    payload = json.dumps(
        {
            "checkpoint": checkpoint,
            "proof": base64.b64encode(ots_bytes).decode(),
            "headers": {str(h): hdr.hex() for h, hdr in headers.items()},
        }
    )
    result = subprocess.run(
        [str(find_binary("verderer-verify")), "ots"],
        input=payload.encode("utf-8"),
        capture_output=True,
    )
    message = result.stdout.decode("utf-8", errors="replace").strip()
    return result.returncode == 0, message


class OpensslTsaAnchorer:
    """A self-hosted RFC 3161 TSA backed by openssl. NOT an independent anchor.

    Its keys live under `tsa_dir`; keep that out of version control (`verderer-data/` is
    gitignored). The TSA's root and signing keys are generated on first use.

    Args:
        tsa_dir: Where the TSA's keys, certificates and working files live.

    Attributes:
        name: The anchorer's name, "dev".
    """

    name = "dev-tsa"

    def __init__(self, tsa_dir: Path) -> None:
        self.dir = Path(tsa_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.openssl = _openssl()
        self._ensure_tsa()

    def _run(self, *args: str) -> None:
        _run_openssl(self.openssl, *args)

    def _p(self, name: str) -> str:
        return (self.dir / name).as_posix()  # forward slashes: safe in openssl configs

    def _ensure_tsa(self) -> None:
        if (self.dir / "root.pem").exists():
            return
        self._run(
            "req", "-x509", "-newkey", "rsa:2048", "-keyout", self._p("ca.key"), "-out", self._p("root.pem"),
            "-days", "3650", "-nodes", "-subj", "/CN=Verderer self-hosted dev TSA root",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )
        self._run(
            "req", "-newkey", "rsa:2048", "-keyout", self._p("tsa.key"), "-out", self._p("tsa.csr"),
            "-nodes", "-subj", "/CN=Verderer self-hosted dev TSA",
        )
        (self.dir / "eku.ext").write_text("extendedKeyUsage=critical,timeStamping\nkeyUsage=critical,digitalSignature\n")
        self._run(
            "x509", "-req", "-in", self._p("tsa.csr"), "-CA", self._p("root.pem"), "-CAkey", self._p("ca.key"),
            "-CAcreateserial", "-days", "3650", "-out", self._p("tsa.crt"), "-extfile", self._p("eku.ext"),
        )
        (self.dir / "serial").write_text("01\n")
        (self.dir / "tsa.cnf").write_text(
            "[tsa]\ndefault_tsa = tc\n[tc]\n"
            f"serial = {self._p('serial')}\ncrypto_device = builtin\n"
            f"signer_cert = {self._p('tsa.crt')}\ncerts = {self._p('root.pem')}\nsigner_key = {self._p('tsa.key')}\n"
            "default_policy = 1.3.6.1.4.1.99999.1\nsigner_digest = sha256\ndigests = sha256, sha512\n"
            "accuracy = secs:1\nordering = yes\ntsa_name = yes\ness_cert_id_chain = no\n"
        )

    def anchor(self, digest: bytes) -> bytes:
        """Timestamp `digest` with the self-hosted TSA.

        Args:
            digest: The SHA-256 to timestamp.

        Returns:
            The RFC 3161 TimeStampToken, DER-encoded.
        """
        self._run("ts", "-query", "-digest", digest.hex(), "-sha256", "-cert", "-out", self._p("req.tsq"))
        self._run(
            "ts", "-reply", "-config", self._p("tsa.cnf"), "-queryfile", self._p("req.tsq"),
            "-token_out", "-out", self._p("token.der"),
        )
        return (self.dir / "token.der").read_bytes()

    def root_pem(self) -> str:
        """Return the self-hosted TSA's root certificate, to pin when verifying.

        Returns:
            The root in PEM form.
        """
        return (self.dir / "root.pem").read_text(encoding="utf-8")


class HttpTsaAnchorer:
    """Submit to a real, independent RFC 3161 TSA over HTTP (M2b-2).

    This is the anchor that gives a *trustworthy* time bound. Best-effort: needs network.
    Polite by construction (identifiable UA, bounded timeout). The DigiCert/FreeTSA roots
    ship pinned in the verifier, so these anchors verify with no `--root`.

    Args:
        name: A known TSA's name from `KNOWN_TSAS`, or a name for a custom one.
        url: The TSA's address; defaults to the known TSA's.
        timeout: Seconds before the request times out.

    Raises:
        AnchorError: If the name isn't a known TSA and no `url` is given.
    """

    def __init__(self, name: str, url: str | None = None, timeout: float = 30.0) -> None:
        resolved = url or KNOWN_TSAS.get(name)
        if not resolved:
            raise AnchorError(f"unknown TSA '{name}' — pass an explicit url")
        self.name = name
        self.url: str = resolved
        self.timeout = timeout
        self.openssl = _openssl()

    def anchor(self, digest: bytes) -> bytes:
        """Get a timestamp token for `digest` from the TSA over HTTP.

        Args:
            digest: The SHA-256 to timestamp.

        Returns:
            The RFC 3161 TimeStampToken, DER-encoded, extracted from the TSA's reply.
        """
        import httpx

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            query = tmp_dir / "req.tsq"
            response = tmp_dir / "resp.tsr"
            token = tmp_dir / "token.der"
            _run_openssl(
                self.openssl, "ts", "-query", "-digest", digest.hex(), "-sha256", "-cert",
                "-out", query.as_posix(),
            )
            reply = httpx.post(
                self.url,
                content=query.read_bytes(),
                timeout=self.timeout,
                headers={
                    "Content-Type": "application/timestamp-query",
                    "User-Agent": "VerdererWatchdog/0.0 (+https://github.com/satchmakua/verderer) polite-anchor",
                },
            )
            reply.raise_for_status()
            response.write_bytes(reply.content)
            _run_openssl(self.openssl, "ts", "-reply", "-in", response.as_posix(), "-token_out", "-out", token.as_posix())
            return token.read_bytes()

    def root_pem(self) -> str:
        """Return nothing to pin: the verifier already ships the DigiCert and FreeTSA roots.

        Returns:
            "".
        """
        return ""  # the verifier ships DigiCert/FreeTSA roots pinned; nothing to stash
