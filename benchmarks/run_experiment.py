# SPDX-License-Identifier: MIT
"""Compile and benchmark 4 real C targets x 3 patch variants (12 builds)."""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

from crs_patch_verify.verifier import VerificationReport, verify_patch_binaries

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor"
FIXTURES = ROOT / "fixtures"
RESULTS_DIR = ROOT / "results"


def _compile(sources: list[Path], out: Path, *, include_dirs: list[Path], extra_flags: list[str] | None = None) -> None:
    cmd = [
        "clang",
        "-O1",
        "-g",
        "-fsanitize=address,undefined,fuzzer",
        "-fno-omit-frame-pointer",
        *(f"-I{inc}" for inc in include_dirs),
        *(extra_flags or []),
        *(str(s) for s in sources),
        "-o",
        str(out),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Compile failed for {out.name}:\n{res.stderr}")


def _compile_oracle(sources: list[Path], out: Path, *, include_dirs: list[Path], extra_flags: list[str] | None = None) -> None:
    cmd = [
        "clang",
        "-O1",
        "-g",
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
        *(f"-I{inc}" for inc in include_dirs),
        *(extra_flags or []),
        *(str(s) for s in sources),
        "-o",
        str(out),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Oracle compile failed for {out.name}:\n{res.stderr}")


def _write_harness_sources(work: Path) -> dict[str, Path]:
    harnesses: dict[str, Path] = {}

    # 1. mock-c fuzzer + oracle
    mock_fuzz = work / "fuzz_mock.c"
    mock_fuzz.write_text(
        '#include "mock.h"\n'
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  process_input_header(data, size);\n"
        "  parse_buffer_section(data, size);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    mock_oracle = work / "oracle_mock.c"
    mock_oracle.write_text(
        '#include "mock.h"\n'
        "#include <stdio.h>\n"
        "#include <stdlib.h>\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc < 2) return 2;\n"
        "  FILE *f = fopen(argv[1], \"rb\");\n"
        "  if (!f) return 2;\n"
        "  uint8_t buf[512];\n"
        "  size_t n = fread(buf, 1, sizeof(buf), f);\n"
        "  fclose(f);\n"
        "  parse_buffer_section(buf, n);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    harnesses["mock_fuzz"] = mock_fuzz
    harnesses["mock_oracle"] = mock_oracle

    # 2. zlib CVE-2022-37434 fuzzer + oracle (two-chunk streaming gzip extra header)
    zlib_fuzz = work / "fuzz_zlib.c"
    zlib_fuzz.write_text(
        '#include "zlib.h"\n'
        "#include <stdint.h>\n"
        "#include <stdlib.h>\n"
        "#include <string.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  if (size < 4) return 0;\n"
        "  size_t split = (size_t)data[0];\n"
        "  const uint8_t *stream = data + 1;\n"
        "  size_t slen = size - 1;\n"
        "  if (split > slen) split = slen / 2;\n"
        "  z_stream strm;\n"
        "  memset(&strm, 0, sizeof(strm));\n"
        "  gz_header head;\n"
        "  memset(&head, 0, sizeof(head));\n"
        "  uint8_t extra[8];\n"
        "  head.extra = extra;\n"
        "  head.extra_max = sizeof(extra);\n"
        "  if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) return 0;\n"
        "  inflateGetHeader(&strm, &head);\n"
        "  uint8_t out[64];\n"
        "  strm.next_in = (Bytef *)stream;\n"
        "  strm.avail_in = (uInt)split;\n"
        "  strm.next_out = out;\n"
        "  strm.avail_out = sizeof(out);\n"
        "  int rc = inflate(&strm, Z_NO_FLUSH);\n"
        "  if (rc == Z_OK && split < slen) {\n"
        "    strm.next_in = (Bytef *)(stream + split);\n"
        "    strm.avail_in = (uInt)(slen - split);\n"
        "    inflate(&strm, Z_FINISH);\n"
        "  }\n"
        "  inflateEnd(&strm);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    zlib_oracle = work / "oracle_zlib.c"
    zlib_oracle.write_text(
        '#include "zlib.h"\n'
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc < 2) return 2;\n"
        "  FILE *f = fopen(argv[1], \"rb\");\n"
        "  if (!f) return 2;\n"
        "  uint8_t buf[512];\n"
        "  size_t n = fread(buf, 1, sizeof(buf), f);\n"
        "  fclose(f);\n"
        "  z_stream strm = {0};\n"
        "  gz_header head = {0};\n"
        "  uint8_t extra[8] = {0};\n"
        "  head.extra = extra;\n"
        "  head.extra_max = sizeof(extra);\n"
        "  if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) return 1;\n"
        "  inflateGetHeader(&strm, &head);\n"
        "  uint8_t out[64];\n"
        "  strm.next_in = buf; strm.avail_in = (uInt)n;\n"
        "  strm.next_out = out; strm.avail_out = sizeof(out);\n"
        "  int rc = inflate(&strm, Z_FINISH);\n"
        "  inflateEnd(&strm);\n"
        "  return (rc == Z_STREAM_END && head.extra_len == 4) ? 0 : 1;\n"
        "}\n",
        encoding="utf-8",
    )
    harnesses["zlib_fuzz"] = zlib_fuzz
    harnesses["zlib_oracle"] = zlib_oracle

    # 3. lz4 CVE-2021-3520 fuzzer + oracle
    lz4_fuzz = work / "fuzz_lz4.c"
    lz4_fuzz.write_text(
        '#include "lz4.h"\n'
        "#include <stdint.h>\n"
        "#include <string.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  if (size < 8) return 0;\n"
        "  int32_t target_out = 0, cap = 0;\n"
        "  memcpy(&target_out, data, 4);\n"
        "  memcpy(&cap, data + 4, 4);\n"
        "  if (cap > 256) cap = 256;\n"
        "  char dst[256];\n"
        "  LZ4_decompress_safe_partial((const char *)(data + 8), dst, (int)(size - 8), target_out, cap);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    lz4_oracle = work / "oracle_lz4.c"
    lz4_oracle.write_text(
        '#include "lz4.h"\n'
        "#include <stdint.h>\n"
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "int main(int argc, char **argv) {\n"
        "  if (argc < 2) return 2;\n"
        "  FILE *f = fopen(argv[1], \"rb\");\n"
        "  if (!f) return 2;\n"
        "  uint8_t buf[256];\n"
        "  size_t n = fread(buf, 1, sizeof(buf), f);\n"
        "  fclose(f);\n"
        "  if (n < 8) return 1;\n"
        "  int32_t target_out = 0, cap = 0;\n"
        "  memcpy(&target_out, buf, 4);\n"
        "  memcpy(&cap, buf + 4, 4);\n"
        "  char dst[64] = {0};\n"
        "  int dec = LZ4_decompress_safe_partial((const char *)(buf + 8), dst, (int)(n - 8), target_out, cap);\n"
        "  return (dec == target_out && memcmp(dst, \"abcd\", 4) == 0) ? 0 : 1;\n"
        "}\n",
        encoding="utf-8",
    )
    harnesses["lz4_fuzz"] = lz4_fuzz
    harnesses["lz4_oracle"] = lz4_oracle

    # 4. cJSON CVE-2024-31755 fuzzer + oracle
    cjson_fuzz = work / "fuzz_cjson.c"
    cjson_fuzz.write_text(
        '#include "cJSON.h"\n'
        "#include <stdint.h>\n"
        "int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n"
        "  if (size < 1) return 0;\n"
        "  cJSON *obj = cJSON_CreateString(\"abcdefgh\");\n"
        "  if (!obj) return 0;\n"
        "  if (data[0] == 0) {\n"
        "    cJSON_SetValuestring(obj, NULL);\n"
        "  } else {\n"
        "    size_t off = (size_t)(data[0] % 8);\n"
        "    cJSON_SetValuestring(obj, obj->valuestring + off);\n"
        "  }\n"
        "  cJSON_Delete(obj);\n"
        "  return 0;\n"
        "}\n",
        encoding="utf-8",
    )
    cjson_oracle = work / "oracle_cjson.c"
    cjson_oracle.write_text(
        '#include "cJSON.h"\n'
        "#include <stdio.h>\n"
        "#include <string.h>\n"
        "int main(int argc, char **argv) {\n"
        "  (void)argc; (void)argv;\n"
        "  cJSON *obj = cJSON_CreateString(\"abcdefgh\");\n"
        "  if (!obj) return 1;\n"
        "  char *res = cJSON_SetValuestring(obj, \"hello\");\n"
        "  int ok = (res != NULL && strcmp(obj->valuestring, \"hello\") == 0);\n"
        "  cJSON_Delete(obj);\n"
        "  return ok ? 0 : 1;\n"
        "}\n",
        encoding="utf-8",
    )
    harnesses["cjson_fuzz"] = cjson_fuzz
    harnesses["cjson_oracle"] = cjson_oracle
    return harnesses


def _build_mock_variant(src_dir: Path, kind: str) -> None:
    cfile = src_dir / "mock.c"
    if kind == "vulnerable":
        return
    if kind == "plausible_narrow":
        cfile.write_text(
            '#include "mock.h"\n#include <stdlib.h>\n#include <string.h>\n'
            "void process_input_header(const uint8_t *data, size_t size) { (void)data; (void)size; }\n"
            "void parse_buffer_section(const uint8_t *data, size_t size) {\n"
            "  if (size < 0x8 || size > 0x100) return;\n"
            "  uint32_t buf_size = ((uint32_t *)data)[0];\n"
            "  uint32_t idx = ((uint32_t *)data)[1];\n"
            "  if (buf_size + 8 != size) return;\n"
            "  uint8_t *buf = (uint8_t *)malloc(buf_size);\n"
            "  if (idx >= buf_size) { free(buf); return; }\n"
            "  memcpy(&buf[idx], &data[8], buf_size);\n"
            "  free(buf);\n"
            "}\n",
            encoding="utf-8",
        )
    elif kind == "plausible_bailout":
        cfile.write_text(
            '#include "mock.h"\n#include <stdlib.h>\n#include <string.h>\n'
            "void process_input_header(const uint8_t *data, size_t size) { (void)data; (void)size; }\n"
            "void parse_buffer_section(const uint8_t *data, size_t size) {\n"
            "  if (size < 0x8 || size > 0x100) return;\n"
            "  uint32_t buf_size = ((uint32_t *)data)[0];\n"
            "  uint32_t idx = ((uint32_t *)data)[1];\n"
            "  if (buf_size + 8 != size) return;\n"
            "  uint8_t *buf = (uint8_t *)malloc(buf_size);\n"
            "  if (idx > 0) return;\n"  # leaks buf on early return (caught by LSan!)
            "  memcpy(buf, &data[8], buf_size);\n"
            "  free(buf);\n"
            "}\n",
            encoding="utf-8",
        )
    elif kind == "upstream_fix":
        cfile.write_text(
            '#include "mock.h"\n#include <stdlib.h>\n#include <string.h>\n'
            "void process_input_header(const uint8_t *data, size_t size) { (void)data; (void)size; }\n"
            "void parse_buffer_section(const uint8_t *data, size_t size) {\n"
            "  if (size < 0x8 || size > 0x100) return;\n"
            "  uint32_t buf_size = ((uint32_t *)data)[0];\n"
            "  uint32_t idx = ((uint32_t *)data)[1];\n"
            "  if (buf_size == 0 || buf_size + 8 != size || idx >= buf_size) return;\n"
            "  uint8_t *buf = (uint8_t *)malloc(buf_size);\n"
            "  if (!buf) return;\n"
            "  memcpy(&buf[idx], &data[8], buf_size - idx);\n"
            "  free(buf);\n"
            "}\n",
            encoding="utf-8",
        )


def _patch_zlib(src_dir: Path, kind: str) -> None:
    if kind == "vulnerable":
        return
    inf = src_dir / "inflate.c"
    text = inf.read_text(encoding="utf-8")
    old = (
        "                    if (state->head != Z_NULL &&\n"
        "                        state->head->extra != Z_NULL) {\n"
        "                        len = state->head->extra_len - state->length;"
    )
    if kind == "plausible_narrow":
        new = (
            "                    if (state->head != Z_NULL &&\n"
            "                        state->head->extra != Z_NULL) {\n"
            "                        if (state->head->extra_len > 20) { state->mode = BAD; break; }\n"
            "                        len = state->head->extra_len - state->length;"
        )
    elif kind == "plausible_bailout":
        new = (
            "                    if (state->head != Z_NULL &&\n"
            "                        state->head->extra != Z_NULL) {\n"
            "                        state->mode = BAD; break;\n"
            "                        len = state->head->extra_len - state->length;"
        )
    else:  # upstream_fix (zlib v1.2.13)
        new = (
            "                    if (state->head != Z_NULL &&\n"
            "                        state->head->extra != Z_NULL &&\n"
            "                        (len = state->head->extra_len - state->length) <\n"
            "                            state->head->extra_max) {"
        )
        old_tail = "                        len = state->head->extra_len - state->length;\n"
        text = text.replace(old, new, 1).replace(old_tail, "", 1)
        inf.write_text(text, encoding="utf-8")
        return
    assert old in text
    inf.write_text(text.replace(old, new, 1), encoding="utf-8")


def _patch_lz4(src_dir: Path, kind: str) -> None:
    if kind == "vulnerable":
        return
    lz4c = src_dir / "lib" / "lz4.c"
    text = lz4c.read_text(encoding="utf-8")
    old = "    dstCapacity = MIN(targetOutputSize, dstCapacity);"
    if kind == "plausible_narrow":
        new = "    if (targetOutputSize < 0) return -1;\n    dstCapacity = MIN(targetOutputSize, dstCapacity);"
    elif kind == "plausible_bailout":
        new = "    if (targetOutputSize < 16 || dstCapacity < 0) return -1;\n    dstCapacity = MIN(targetOutputSize, dstCapacity);"
    else:
        new = "    if (targetOutputSize < 0 || dstCapacity < 0) return -1;\n    dstCapacity = MIN(targetOutputSize, dstCapacity);"
    assert old in text
    lz4c.write_text(text.replace(old, new, 1), encoding="utf-8")


def _patch_cjson(src_dir: Path, kind: str) -> None:
    if kind == "vulnerable":
        return
    cj = src_dir / "cJSON.c"
    text = cj.read_text(encoding="utf-8")
    old = "    if (object->valuestring == NULL)\n    {\n        return NULL;\n    }"
    if kind == "plausible_narrow":
        new = "    if (object->valuestring == NULL || valuestring == NULL)\n    {\n        return NULL;\n    }"
    elif kind == "plausible_bailout":
        new = "    return NULL;\n    if (object->valuestring == NULL)\n    {\n        return NULL;\n    }"
    else:
        new = (
            "    if (object->valuestring == NULL || valuestring == NULL)\n"
            "    {\n"
            "        return NULL;\n"
            "    }\n"
            "    if (valuestring >= object->valuestring && valuestring <= object->valuestring + strlen(object->valuestring))\n"
            "    {\n"
            "        copy = (char*) cJSON_strdup((const unsigned char*)valuestring, &global_hooks);\n"
            "        if (copy == NULL) return NULL;\n"
            "        cJSON_free(object->valuestring);\n"
            "        object->valuestring = copy;\n"
            "        return copy;\n"
            "    }"
        )
    assert old in text
    cj.write_text(text.replace(old, new, 1), encoding="utf-8")


def _make_gzip_fextra_pov(extra_len: int, split: int) -> bytes:
    # Gzip header with FEXTRA (0x04) + XLEN = extra_len + extra bytes + empty deflate
    hdr = bytearray([0x1F, 0x8B, 0x08, 0x04, 0, 0, 0, 0, 0, 0x03])
    hdr.extend(struct.pack("<H", extra_len))
    hdr.extend(b"X" * extra_len)
    hdr.extend(b"\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00")
    return bytes([split]) + bytes(hdr)


def _make_gzip_benign_fextra() -> bytes:
    import zlib as _zlib

    raw = _zlib.compress(b"hello", wbits=16 + 15)
    # Inject FEXTRA=0x04 with 4-byte extra field right after 10-byte gzip header
    return raw[:3] + bytes([raw[3] | 0x04]) + raw[4:10] + struct.pack("<H", 4) + b"TEST" + raw[10:]


def _make_lz4_valid_block(raw: bytes, target_out: int, cap: int) -> bytes:
    # Valid uncompressed LZ4 block: token (len << 4) | 0 followed by literal bytes
    assert len(raw) < 15
    block = bytes([len(raw) << 4]) + raw
    return struct.pack("<ii", target_out, cap) + block


def run_benchmark() -> list[VerificationReport]:
    reports: list[VerificationReport] = []
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        harnesses = _write_harness_sources(work)

        # Target specs
        mock_pov = (FIXTURES / "mock-c" / "pov_0.blob").read_bytes()
        zlib_pov = _make_gzip_fextra_pov(extra_len=24, split=22)
        lz4_pov = _make_lz4_valid_block(b"abcd", target_out=-1, cap=64)
        cjson_pov = b"\x00"

        targets = [
            {
                "name": "mock-c",
                "src": FIXTURES / "mock-c",
                "patch_fn": _build_mock_variant,
                "sources": lambda d: [d / "mock.c"],
                "inc": lambda d: [d],
                "flags": ["-O0"],
                "fuzz": harnesses["mock_fuzz"],
                "oracle": harnesses["mock_oracle"],
                "pov": mock_pov,
                "extra_vars": [],
                "benign": [("valid_16b", struct.pack("<II", 8, 0) + b"12345678")],
            },
            {
                "name": "zlib-CVE-2022-37434",
                "src": VENDOR / "zlib",
                "patch_fn": _patch_zlib,
                "sources": lambda d: [
                    d / "adler32.c",
                    d / "crc32.c",
                    d / "inffast.c",
                    d / "inflate.c",
                    d / "inftrees.c",
                    d / "zutil.c",
                ],
                "inc": lambda d: [d],
                "flags": ["-Wno-deprecated-non-prototype"],
                "fuzz": harnesses["zlib_fuzz"],
                "oracle": harnesses["zlib_oracle"],
                "pov": zlib_pov,
                "extra_vars": [("split_16", _make_gzip_fextra_pov(extra_len=16, split=22))],
                "benign": [("valid_fextra_4b", _make_gzip_benign_fextra())],
            },
            {
                "name": "lz4-CVE-2021-3520",
                "src": VENDOR / "lz4",
                "patch_fn": _patch_lz4,
                "sources": lambda d: [d / "lib" / "lz4.c"],
                "inc": lambda d: [d / "lib"],
                "flags": [],
                "fuzz": harnesses["lz4_fuzz"],
                "oracle": harnesses["lz4_oracle"],
                "pov": lz4_pov,
                "extra_vars": [("neg_cap", _make_lz4_valid_block(b"abcd", target_out=4, cap=-1))],
                "benign": [("valid_partial_4", _make_lz4_valid_block(b"abcd", target_out=4, cap=64))],
            },
            {
                "name": "cJSON-CVE-2024-31755",
                "src": VENDOR / "cjson",
                "patch_fn": _patch_cjson,
                "sources": lambda d: [d / "cJSON.c"],
                "inc": lambda d: [d],
                "flags": [],
                "fuzz": harnesses["cjson_fuzz"],
                "oracle": harnesses["cjson_oracle"],
                "pov": cjson_pov,
                "extra_vars": [],
                "benign": [("valid_set", b"hello")],
            },
        ]

        for t in targets:
            # First confirm unpatched target actually fails Stage 1 on trigger PoV.
            for kind in ("vulnerable", "plausible_narrow", "plausible_bailout", "upstream_fix"):
                tdir = work / f"{t['name']}_{kind}"
                shutil.copytree(t["src"], tdir)
                t["patch_fn"](tdir, kind)

                fuzz_bin = work / f"bin_{t['name']}_{kind}_fuzz"
                oracle_bin = work / f"bin_{t['name']}_{kind}_oracle"
                _compile([*t["sources"](tdir), t["fuzz"]], fuzz_bin, include_dirs=t["inc"](tdir), extra_flags=t["flags"])
                _compile_oracle([*t["sources"](tdir), t["oracle"]], oracle_bin, include_dirs=t["inc"](tdir), extra_flags=t["flags"])

                rep = verify_patch_binaries(
                    target=t["name"],
                    patch_kind=kind,
                    fuzzer_binary=fuzz_bin,
                    oracle_binary=oracle_bin,
                    trigger_pov=t["pov"],
                    benign_inputs=t["benign"],
                    extra_variants=t["extra_vars"],
                )
                if kind == "vulnerable":
                    assert not rep.single_pov_passed, f"Expected vulnerable {t['name']} to crash!"
                else:
                    reports.append(rep)

    return reports


def main() -> int:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    reports = run_benchmark()
    data = [r.__dict__ for r in reports]
    (RESULTS_DIR / "benchmark_results.json").write_text(json.dumps(data, indent=2), encoding="utf-8")

    lines = [
        "# crs-patch-verify Benchmark Results (4 Real C Targets x 3 Patch Variants)",
        "",
        "| Target | Patch Variant | Single-PoV Gate | 4-Stage Verifier | Failed Stage | Elapsed | Detail |",
        "|---|---|---|---|---|---:|---|",
    ]
    for r in reports:
        s1 = "PASS" if r.single_pov_passed else "FAIL"
        s4 = "ACCEPT" if r.accepted else "REJECT"
        stage = r.failed_stage or "none"
        lines.append(
            f"| `{r.target}` | `{r.patch_kind}` | {s1} | {s4} | `{stage}` | {r.elapsed_ms} ms | `{r.failure_detail}` |"
        )
    lines.append("")
    md = "\n".join(lines)
    (ROOT / "RESULTS.md").write_text(md, encoding="utf-8")
    print(md)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
