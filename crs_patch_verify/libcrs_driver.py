# SPDX-License-Identifier: MIT
"""OSS-CRS container entrypoint bridging libCRS sidecar commands with verification."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from crs_patch_verify.mutator import generate_pov_variants


def _run_libcrs(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["libCRS", *args], capture_output=True, text=True, check=False)


def evaluate_patch_via_libcrs(patch_file: Path, pov_file: Path, harness: str) -> dict:
    """Build patch via builder-sidecar, replay PoV + variants via runner-sidecar, and run tests."""
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        build_dir = work / "build"
        b_res = _run_libcrs(["apply-patch-build", str(patch_file), str(build_dir)])
        if b_res.returncode != 0:
            return {"accepted": False, "stage": "apply-patch-build", "detail": b_res.stderr.strip()}

        rebuild_id = (build_dir / "rebuild_id").read_text(encoding="utf-8").strip()
        variants = [("trigger", pov_file.read_bytes()), *generate_pov_variants(pov_file.read_bytes())]
        for idx, (label, data) in enumerate(variants):
            vpath = work / f"v_{idx}.bin"
            vpath.write_bytes(data)
            r_dir = work / f"run_{idx}"
            p_res = _run_libcrs(["run-pov", str(vpath), str(r_dir), "--harness", harness, "--rebuild-id", rebuild_id])
            if p_res.returncode != 0:
                return {"accepted": False, "stage": f"run-pov:{label}", "rebuild_id": rebuild_id}

        test_dir = work / "test"
        t_res = _run_libcrs(["apply-patch-test", str(patch_file), str(test_dir)])
        if t_res.returncode != 0:
            return {"accepted": False, "stage": "apply-patch-test", "rebuild_id": rebuild_id}

        return {"accepted": True, "stage": "verified", "rebuild_id": rebuild_id, "variants_checked": len(variants)}


def main() -> int:
    harness = os.environ.get("OSS_CRS_TARGET_HARNESS", "")
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        povs_dir = work / "povs"
        patches_dir = work / "patches"
        povs_dir.mkdir()
        patches_dir.mkdir()
        _run_libcrs(["fetch", "pov", str(povs_dir)])
        _run_libcrs(["fetch", "patch", str(patches_dir)])

        pov_files = sorted(povs_dir.iterdir())
        patch_files = sorted(patches_dir.iterdir())
        if not pov_files or not patch_files or not harness:
            return 0

        verdicts = [evaluate_patch_via_libcrs(patch, pov_files[0], harness) for patch in patch_files]
        report = work / "verification_report.json"
        report.write_text(json.dumps(verdicts, indent=2), encoding="utf-8")
        _run_libcrs(["submit", "report", str(report)])
        for patch, v in zip(patch_files, verdicts):
            if v["accepted"]:
                _run_libcrs(["submit", "patch", str(patch)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
