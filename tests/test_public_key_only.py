"""The scheduled run cuts key.json to its public half once signing is done, so later steps
(installs, the site build) cannot read the private key. The script must never leave it behind."""

import importlib.util
import json
from pathlib import Path

_SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "public_key_only.py"
_spec = importlib.util.spec_from_file_location("public_key_only", _SCRIPT)
assert _spec is not None and _spec.loader is not None
public_key_only = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(public_key_only)


def test_private_half_is_removed_and_the_public_half_kept(tmp_path: Path) -> None:
    key = tmp_path / "key.json"
    key.write_text(json.dumps({"name": "log", "private_hex": "ab" * 32, "public_hex": "cd" * 32}), encoding="utf-8")
    assert public_key_only.strip(key) == "private half removed"
    assert json.loads(key.read_text(encoding="utf-8")) == {"name": "log", "public_hex": "cd" * 32}
    assert "ab" * 32 not in key.read_text(encoding="utf-8")
    assert public_key_only.strip(key) == "already public-only"  # safe to run again


def test_a_missing_file_is_fine_and_an_unreadable_one_is_deleted(tmp_path: Path) -> None:
    assert public_key_only.strip(tmp_path / "absent.json") == "no key file"
    broken = tmp_path / "key.json"
    broken.write_text('{"private_hex": "ab', encoding="utf-8")  # truncated: cannot be trimmed safely
    assert public_key_only.strip(broken) == "unreadable key file removed"
    assert not broken.exists()
    no_public = tmp_path / "key2.json"
    no_public.write_text(json.dumps({"private_hex": "ab" * 32}), encoding="utf-8")
    assert public_key_only.strip(no_public) == "unreadable key file removed" and not no_public.exists()
