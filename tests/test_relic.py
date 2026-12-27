import importlib.util
import json
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "verify_relic", ROOT / "scripts/verify_relic.py"
)
assert SPEC and SPEC.loader
VERIFY_RELIC = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY_RELIC)


def test_checked_in_relic_matches_candidate():
    result = VERIFY_RELIC.verify(ROOT, ROOT / "scripts/verify_relic.py")
    assert result["valid"] is True
    assert all(result["checks"].values())


def test_relic_metadata_digest_binds_every_asserted_field():
    relic = json.loads((ROOT / "RELIC.json").read_text(encoding="utf-8"))
    expected = relic["metadata_digest"]
    for field in sorted(VERIFY_RELIC.REQUIRED_FIELDS - {"metadata_digest"}):
        mutated = dict(relic)
        mutated[field] = f"{mutated[field]}-forged"
        assert VERIFY_RELIC.metadata_digest(mutated) != expected, field


def test_relic_schema_rejects_unbound_fields():
    relic = json.loads((ROOT / "RELIC.json").read_text(encoding="utf-8"))
    relic["claim"] = "unsupported"
    assert set(relic) != VERIFY_RELIC.REQUIRED_FIELDS


def test_generated_verification_environment_is_not_tracked():
    result = subprocess.run(
        ["git", "ls-files", "-z", ".tmp-verify"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    assert result.stdout == b"", "generated verification environments must not be tracked"


def test_generated_verification_environment_is_ignored():
    result = subprocess.run(
        ["git", "check-ignore", "--no-index", ".tmp-verify/bin/python"],
        cwd=ROOT,
        capture_output=True,
    )
    assert result.returncode == 0


def _repository(tmp_path):
    root = tmp_path / "repository"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


@pytest.mark.parametrize("tracked", [False, True])
def test_relic_rejects_symlink_without_reading_external_target(tmp_path, tracked):
    root = _repository(tmp_path)
    external = tmp_path / "external.txt"
    external.write_bytes(b"unchanged")
    (root / "linked.txt").symlink_to(external)
    if tracked:
        subprocess.run(["git", "add", "linked.txt"], cwd=root, check=True)
    with pytest.raises(RuntimeError, match="regular files only"):
        VERIFY_RELIC.repository_files(root)
    assert external.read_bytes() == b"unchanged"


def test_relic_ignores_untracked_verification_environment(tmp_path):
    root = _repository(tmp_path)
    (root / ".gitignore").write_bytes((ROOT / ".gitignore").read_bytes())
    generated = root / ".tmp-verify/bin"
    generated.mkdir(parents=True)
    (generated / "python").symlink_to(tmp_path / "missing-interpreter")
    source = root / "source.txt"
    source.write_bytes(b"source")
    included = {path.relative_to(root).as_posix() for path in VERIFY_RELIC.repository_files(root)}
    assert included == {".gitignore", "source.txt"}


def test_ignore_rule_cannot_hide_force_tracked_symlink(tmp_path):
    root = _repository(tmp_path)
    (root / ".gitignore").write_bytes((ROOT / ".gitignore").read_bytes())
    generated = root / ".tmp-verify/bin"
    generated.mkdir(parents=True)
    (generated / "python").symlink_to(tmp_path / "missing-interpreter")
    subprocess.run(["git", "add", "-f", ".tmp-verify/bin/python"], cwd=root, check=True)
    with pytest.raises(RuntimeError, match="regular files only"):
        VERIFY_RELIC.repository_files(root)
