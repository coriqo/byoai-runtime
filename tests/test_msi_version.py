"""MSI versions sort the way the releases do (pre-releases before their release)."""
from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "build_shield_standalone", Path(__file__).resolve().parents[1] / "scripts" / "build_shield_standalone.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


def _key(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def test_releases_sort_after_their_pre_releases():
    order = ["0.1.0.dev2", "0.1.0a7", "0.1.0b1", "0.1.0rc1", "0.1.0", "0.1.1a1", "0.1.1", "0.2.0a1", "1.0.0"]
    got = [build.msi_version(v) for v in order]
    assert got == sorted(got, key=_key)
    assert len(set(got)) == len(got)


def test_examples():
    assert build.msi_version("0.1.0a7") == "0.1.107"
    assert build.msi_version("0.1.0") == "0.1.999"


@pytest.mark.parametrize("bad", ["0.1", "0.1.0.post1", "0.1.0a100", "0.1.66", "256.0.0"])
def test_unrepresentable_versions_are_refused(bad):
    with pytest.raises(SystemExit):
        build.msi_version(bad)
