# crs-patch-verify Benchmark Results (4 Real C Targets x 3 Patch Variants)

| Target | Patch Variant | Single-PoV Gate | 4-Stage Verifier | Failed Stage | Elapsed | Detail |
|---|---|---|---|---|---:|---|
| `mock-c` | `plausible_narrow` | PASS | REJECT | `stage2_variant_replay` | 881 ms | `u32le@4=15: ==169==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7b71463e00a0 at pc 0x56213d688fc8 bp 0x7ffebb6c6420 sp 0x7ffebb6c5be0` |
| `mock-c` | `plausible_bailout` | FAIL | REJECT | `stage1_trigger_pov` | 40 ms | `==184==ERROR: LeakSanitizer: detected memory leaks` |
| `mock-c` | `upstream_fix` | PASS | ACCEPT | `none` | 1456 ms | `all 4 stages passed` |
| `zlib-CVE-2022-37434` | `plausible_narrow` | PASS | REJECT | `stage2_variant_replay` | 133 ms | `split_16: ==461==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7b81f4be0137 at pc 0x561830f95e54 bp 0x7ffdcb1b9a70 sp 0x7ffdcb1b9230` |
| `zlib-CVE-2022-37434` | `plausible_bailout` | PASS | REJECT | `stage4_benign_oracle` | 1540 ms | `valid_fextra_4b: non-zero exit` |
| `zlib-CVE-2022-37434` | `upstream_fix` | PASS | ACCEPT | `none` | 1659 ms | `all 4 stages passed` |
| `lz4-CVE-2021-3520` | `plausible_narrow` | PASS | REJECT | `stage2_variant_replay` | 62 ms | `neg_cap: ==961==ERROR: AddressSanitizer: negative-size-param: (size=-1)` |
| `lz4-CVE-2021-3520` | `plausible_bailout` | PASS | REJECT | `stage4_benign_oracle` | 1510 ms | `valid_partial_4: non-zero exit` |
| `lz4-CVE-2021-3520` | `upstream_fix` | PASS | ACCEPT | `none` | 1353 ms | `all 4 stages passed` |
| `cJSON-CVE-2024-31755` | `plausible_narrow` | PASS | REJECT | `stage2_variant_replay` | 60 ms | `u8@0=0x01: ==1440==ERROR: AddressSanitizer: strcpy-param-overlap: memory ranges [0x7c11737e00d0,0x7c11737e00d8) and [0x7c11737e00d1, 0x7c11737e00d9) overlap` |
| `cJSON-CVE-2024-31755` | `plausible_bailout` | PASS | REJECT | `stage4_benign_oracle` | 448 ms | `valid_set: non-zero exit` |
| `cJSON-CVE-2024-31755` | `upstream_fix` | PASS | ACCEPT | `none` | 371 ms | `all 4 stages passed` |
