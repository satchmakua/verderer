"""Cut a ledger `key.json` down to its public half, in place.

The scheduled watchdog signs in exactly one step. Everything after it (timestamping, the
export, proof bundles, the site build, alerts) only reads the signed checkpoint and the
public key, so the private half has no business staying on disk while package installs and
third-party build code run. This rewrites `key.json` to `{"name", "public_hex"}`.

Safe to run any number of times, and on a file that is missing (nothing to do). A file that
cannot be parsed is deleted rather than left behind: better no key than a readable private one.
Never prints key material.

Usage: python scripts/public_key_only.py <path/to/key.json>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def strip(path: Path) -> str:
    """Rewrite a key file to its public half.

    Args:
        path: The `key.json` to cut down.

    Returns:
        What was done, in a few words; never any key material.
    """
    if not path.exists():
        return "no key file"
    try:
        key = json.loads(path.read_text(encoding="utf-8"))
        public = {"name": key.get("name", ""), "public_hex": str(key["public_hex"])}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        path.unlink(missing_ok=True)
        return "unreadable key file removed"
    had_private = "private_hex" in key
    path.write_text(json.dumps(public), encoding="utf-8")
    return "private half removed" if had_private else "already public-only"


def main(argv: list[str]) -> int:
    """Run the script.

    Args:
        argv: The full argument list, program name first.

    Returns:
        0 on success, 2 for a usage error.
    """
    if len(argv) != 2:
        print("usage: public_key_only.py <path/to/key.json>", file=sys.stderr)
        return 2
    print(f"key.json: {strip(Path(argv[1]))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
