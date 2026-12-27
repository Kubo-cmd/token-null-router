import importlib.util
import shutil
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "verify_clean_package", ROOT / "scripts/verify_clean_package.py"
)
assert SPEC and SPEC.loader
VERIFY_PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY_PACKAGE)


def test_clean_package_excludes_generated_verification_environment(tmp_path):
    source = tmp_path / "source"
    generated = source / ".tmp-verify/bin"
    generated.mkdir(parents=True)
    (generated / "python").symlink_to(tmp_path / "missing-interpreter")
    (source / "source.txt").write_bytes(b"source")
    copied = tmp_path / "copied"
    shutil.copytree(source, copied, ignore=VERIFY_PACKAGE.ignore)
    assert not (copied / ".tmp-verify").exists()
    assert (copied / "source.txt").read_bytes() == b"source"
