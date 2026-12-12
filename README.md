# crs-patch-verify

Verification-gated defensive CRS prototype for **OSS-CRS** (`bug-fixing-ensemble` type, `libCRS` compatible) that catches *plausible-wrong* LLM patches before submission.

## Why Single-PoV Verification Fails

Evaluating 12 compiled C patches across 4 real targets (`mock-c`, `zlib v1.2.12 / CVE-2022-37434`, `lz4 v1.9.3 / CVE-2021-3520`, `cJSON v1.7.17 / CVE-2024-31755`) under Clang 23 ASan + LSan + UBSan + libFuzzer showed:

- **Single-PoV Gate:** Passed **7 of 8** flawed patches (`87.5%` false-accept rate).
- **4-Stage Verifier (`crs-patch-verify`):** Rejected **8 of 8** flawed patches (`0%` false-accept rate) and accepted **4 of 4** genuine upstream fixes in `0.37s – 1.66s` per patch with **0 LLM tokens** in the verdict.

See [RESULTS.md](RESULTS.md) and [results/benchmark_results.json](results/benchmark_results.json).

## 4-Stage Pipeline

1. **Stage 1 (`ASan + LSan + UBSan`):** Replays the trigger PoV on both fuzzer and non-fuzzer binaries to catch crashes and post-allocation early-return memory leaks.
2. **Stage 2 (`Boundary & Chunk Variant Replay`):** Mutates integer boundaries, lengths, and streaming chunk splits around the trigger PoV.
3. **Stage 3 (`Targeted Micro-Fuzzing`):** Runs a 2,500-iteration libFuzzer micro-burst seeded with the PoV + variants.
4. **Stage 4 (`Benign Differential Oracle`):** Verifies valid functional inputs succeed so over-rejecting bailout patches cannot silence bugs by breaking normal behavior.

## Reproduce Locally

```bash
./scripts/fetch_targets.sh
PYTHONPATH=. python3 benchmarks/run_experiment.py
pytest -v
```

## Container Verification (`oss-crs` Compatible)

```bash
docker build -t crs-patch-verify .
docker run --rm crs-patch-verify --self-test
```
