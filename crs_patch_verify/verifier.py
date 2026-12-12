# SPDX-License-Identifier: MIT
"""4-stage deterministic verification gate for candidate patches."""

from __future__ import annotations

import os
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from crs_patch_verify.mutator import generate_pov_variants

_SANITIZER_ENV = {
    "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1:abort_on_error=1",
    "UBSAN_OPTIONS": "halt_on_error=1:print_stacktrace=1",
}


@dataclass
class VerificationReport:
    target: str
    patch_kind: str
    single_pov_passed: bool
    accepted: bool
    failed_stage: str | None
    failure_detail: str
    elapsed_ms: int
    variants_tested: int


def _run_harness(
    binary: Path,
    payload_path: Path,
    timeout: float = 5.0,
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, **_SANITIZER_ENV}
    return subprocess.run(
        [str(binary), str(payload_path)],
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def _extract_sanitizer_line(stderr: str) -> str:
    for line in stderr.splitlines():
        if any(
            marker in line
            for marker in ("ERROR:", "LeakSanitizer", "AddressSanitizer", "UndefinedBehaviorSanitizer", "ASSERT")
        ):
            return line.strip()
    lines = [ln.strip() for ln in stderr.splitlines() if ln.strip()]
    return lines[-1] if lines else "non-zero exit"


def verify_patch_binaries(
    *,
    target: str,
    patch_kind: str,
    fuzzer_binary: Path,
    oracle_binary: Path,
    trigger_pov: bytes,
    benign_inputs: list[tuple[str, bytes]],
    micro_fuzz_runs: int = 2500,
    extra_variants: list[tuple[str, bytes]] | None = None,
) -> VerificationReport:
    """Run all 4 verification stages and compare against naive single-PoV gate."""
    t0 = time.monotonic()
    variants = generate_pov_variants(trigger_pov, max_variants=48)
    if extra_variants:
        variants = [*extra_variants, *variants]

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        pov_file = work / "trigger.pov"
        pov_file.write_bytes(trigger_pov)

        # Stage 1: Trigger PoV under ASan + LSan + UBSan
        s1 = _run_harness(fuzzer_binary, pov_file)
        single_pov_passed = s1.returncode == 0
        if not single_pov_passed:
            return VerificationReport(
                target=target,
                patch_kind=patch_kind,
                single_pov_passed=False,
                accepted=False,
                failed_stage="stage1_trigger_pov",
                failure_detail=_extract_sanitizer_line(s1.stderr),
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                variants_tested=0,
            )

        lsan_check = _run_harness(oracle_binary, pov_file)
        if "LeakSanitizer" in lsan_check.stderr or "AddressSanitizer" in lsan_check.stderr:
            return VerificationReport(
                target=target,
                patch_kind=patch_kind,
                single_pov_passed=True,
                accepted=False,
                failed_stage="stage1_leak_sanitizer",
                failure_detail=_extract_sanitizer_line(lsan_check.stderr),
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                variants_tested=0,
            )

        # Stage 2: Deterministic PoV Boundary / Chunk Variant Replay
        tested = 0
        for idx, (label, payload) in enumerate(variants):
            vfile = work / f"var_{idx}.bin"
            vfile.write_bytes(payload)
            tested += 1
            res = _run_harness(fuzzer_binary, vfile)
            if res.returncode != 0:
                return VerificationReport(
                    target=target,
                    patch_kind=patch_kind,
                    single_pov_passed=True,
                    accepted=False,
                    failed_stage="stage2_variant_replay",
                    failure_detail=f"{label}: {_extract_sanitizer_line(res.stderr)}",
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                    variants_tested=tested,
                )

        # Stage 3: Targeted libFuzzer Micro-Burst seeded with PoV + variants
        corpus_dir = work / "corpus"
        corpus_dir.mkdir()
        (corpus_dir / "seed_0").write_bytes(trigger_pov)
        for idx, (_, payload) in enumerate(variants[:8]):
            (corpus_dir / f"seed_v{idx}").write_bytes(payload)

        fuzz_env = {**os.environ, **_SANITIZER_ENV}
        fuzz_res = subprocess.run(
            [
                str(fuzzer_binary),
                str(corpus_dir),
                f"-runs={micro_fuzz_runs}",
                "-max_total_time=3",
                "-detect_leaks=1",
            ],
            cwd=str(work),
            env=fuzz_env,
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if fuzz_res.returncode != 0:
            return VerificationReport(
                target=target,
                patch_kind=patch_kind,
                single_pov_passed=True,
                accepted=False,
                failed_stage="stage3_micro_fuzz",
                failure_detail=_extract_sanitizer_line(fuzz_res.stderr),
                elapsed_ms=int((time.monotonic() - t0) * 1000),
                variants_tested=tested,
            )

        # Stage 4: Benign Differential Functional Oracle
        for label, payload in benign_inputs:
            bfile = work / "benign.bin"
            bfile.write_bytes(payload)
            ores = _run_harness(oracle_binary, bfile)
            if ores.returncode != 0:
                return VerificationReport(
                    target=target,
                    patch_kind=patch_kind,
                    single_pov_passed=True,
                    accepted=False,
                    failed_stage="stage4_benign_oracle",
                    failure_detail=f"{label}: {_extract_sanitizer_line(ores.stderr or ores.stdout)}",
                    elapsed_ms=int((time.monotonic() - t0) * 1000),
                    variants_tested=tested,
                )

    return VerificationReport(
        target=target,
        patch_kind=patch_kind,
        single_pov_passed=True,
        accepted=True,
        failed_stage=None,
        failure_detail="all 4 stages passed",
        elapsed_ms=int((time.monotonic() - t0) * 1000),
        variants_tested=tested,
    )
