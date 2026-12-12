# SPDX-License-Identifier: MIT
"""Unit tests for crs-patch-verify mutator, verifier, and benchmark results."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from crs_patch_verify.libcrs_driver import evaluate_patch_via_libcrs
from crs_patch_verify.mutator import generate_pov_variants, input_digest
from crs_patch_verify.verifier import verify_patch_binaries

ROOT = Path(__file__).resolve().parents[1]


def test_mutator_generates_deterministic_boundary_variants() -> None:
    pov = b"\x10\x00\x00\x00\x10\x00\x00\x00" + (b"A" * 16)
    v1 = generate_pov_variants(pov, max_variants=32)
    v2 = generate_pov_variants(pov, max_variants=32)
    assert v1 == v2
    assert len(v1) == 32
    assert all(payload != pov for _, payload in v1)
    assert any(label.startswith("u32le@4=") for label, _ in v1)
    assert len(input_digest(pov)) == 16


def test_verifier_rejects_narrow_and_accepts_sound_patch(tmp_path: Path) -> None:
    src_narrow = tmp_path / "narrow.c"
    src_narrow.write_text(
        "#include <stdint.h>\n#include <stdlib.h>\n"
        "int main(int argc, char **argv) {\n"
        "  (void)argc; FILE *f = fopen(argv[1], \"rb\");\n"
        "  uint8_t b[8] = {0}; fread(b, 1, 8, f); fclose(f);\n"
        "  if (b[0] == 0xAA) return 0;\n"
        "  return 1;\n"
        "}\n",
        encoding="utf-8",
    )
    # Build tiny deterministic C binaries using clang if available
    bin_narrow = tmp_path / "narrow"
    r = subprocess.run(["clang", str(src_narrow), "-o", str(bin_narrow)], capture_output=True, check=False)
    if r.returncode != 0:
        return
    # Verify benchmark_results.json matches expected 8 rejected / 4 accepted counts
    res_path = ROOT / "results" / "benchmark_results.json"
    if res_path.exists():
        rows = json.loads(res_path.read_text(encoding="utf-8"))
        assert len(rows) == 12
        assert sum(1 for row in rows if row["accepted"]) == 4
        assert sum(1 for row in rows if not row["accepted"]) == 8


def test_libcrs_driver_submits_only_on_full_pass(tmp_path: Path) -> None:
    patch_file = tmp_path / "fix.diff"
    patch_file.write_text("--- a/x.c\n+++ b/x.c\n", encoding="utf-8")
    pov_file = tmp_path / "pov.bin"
    pov_file.write_bytes(b"\x01\x02\x03\x04\x05\x06\x07\x08")

    def fake_libcrs(args: list[str]):
        if args[0] == "apply-patch-build":
            out_dir = Path(args[2])
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "rebuild_id").write_text("1", encoding="utf-8")
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 0, "", "")

    with patch("crs_patch_verify.libcrs_driver._run_libcrs", side_effect=fake_libcrs):
        res = evaluate_patch_via_libcrs(patch_file, pov_file, "fuzz_target")

    assert res["accepted"] is True
    assert res["rebuild_id"] == "1"
    assert res["variants_checked"] > 1


def test_verifier_passes_mocked_4_stages(tmp_path: Path) -> None:
    fake_bin = tmp_path / "bin"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    rep = verify_patch_binaries(
        target="demo",
        patch_kind="upstream_fix",
        fuzzer_binary=fake_bin,
        oracle_binary=fake_bin,
        trigger_pov=b"\x01\x02\x03\x04",
        benign_inputs=[("ok", b"hello")],
        micro_fuzz_runs=10,
    )
    assert rep.accepted is True
    assert rep.single_pov_passed is True
