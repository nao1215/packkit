# Testing

`just ci` runs everything below except the nightly job and mutation testing. Tests run on the Erlang and JavaScript targets, on the Gleam floor (1.14.0, OTP 27, Node 22) and on the latest Gleam 1.x.

## Examples and unit tests

`test/packkit/<format>_test.gleam` checks each codec and archive format (tar, zip, 7z, ar, cpio, gzip, zstd, xz, bzip2, lz4, snappy, brotli, LZW) against hand-made and specification inputs, including malformed and truncated streams and resource limits. `test/packkit/readme_examples_test.gleam` runs the README examples.

## Public API

`test/public_api.txt` lists every public type, constructor, constant and function signature, written by `scripts/public_api.py` from `gleam export package-interface`. CI and `just public-api-check` fail when the API no longer matches the file, so a removed function, a changed signature or a new constructor shows up in review. After an intended change, run `just public-api-update` and commit the file.

## Limits and malformed input

`test/packkit/limits_matrix_test.gleam` reads a valid archive with every reader, ZIP method and 7z method and encryption mode, and a valid stream with every codec, with one field of `Limits` set just below what the input needs, and expects `LimitExceeded` naming that field. `test/packkit/length_field_test.gleam` and `unsafe_path_read_test.gleam` feed hand-made headers with negative, oversized or inconsistent length fields and paths with `..`, and `checksum_verification_test.gleam` flips bytes covered by the LZ4 and Snappy checksums.

`test/packkit/mutation_fuzz_test.gleam` starts from valid streams and archives for every decoder, applies one to four random edits (flipped bytes, truncation, inserted bytes, 32-bit fields overwritten with values such as `0xFFFFFFFF`, deleted runs) and checks that the decoder returns a `Result` within the limits: no panic or hang, no output over `max_output_bytes`, no more entries than `max_members`, and only safe paths within the name and depth limits. It uses metamon with the fixed seed described under Generated properties; the nightly job runs it with new seeds and ten times the cases.

## Generated properties

`test/packkit/property_test.gleam` uses metamon: every codec decodes what it encodes, the tar and zip recipes round-trip random entries, `entry_by_path` agrees with a linear search, and the cumulative output limit holds across multi-member streams.

Every metamon test takes its configuration from `test/packkit/property_config.gleam`, which replays one fixed seed, so `gleam test` checks the same inputs on every run. `PACKKIT_PROPERTY_SEED=random` draws a new seed for each property, and `PACKKIT_PROPERTY_SEED=<n>` replays seed `n`.

## Differential testing

- Fixed corpora: `test/packkit/gzip_differential_test.gleam`, `bzip2_differential_test.gleam`, `xz_differential_test.gleam` and `lz4_differential_test.gleam` decode streams written by the system `gzip`, `bzip2`, `xz` and `lz4` tools and compare with the original bytes.
- Random inputs: `test/packkit_reference_differential_test.gleam` compares packkit with OTP's `zlib`, `erlang:crc32` / `adler32` and `crypto` on the Erlang target and with Node's `zlib` and `crypto` on JavaScript (FFI in `test/packkit_reference_ffi.erl` and `.mjs`). The reference must inflate what packkit's fixed and dynamic DEFLATE, zlib and gzip encoders write, packkit must decode what the reference compresses, and CRC-32, Adler-32, SHA-256, SHA-1, HMAC-SHA1 and PBKDF2-HMAC-SHA1 must agree, as must the incremental SHA-256 with the one-shot one. Inputs mix arbitrary bytes with runs, repeated phrases and a phrase repeated after up to 1.5 KiB of filler, so the match finder and both Huffman modes are reached. A boundary test also plants a match at the first and last distance of every RFC 1951 distance bucket up to 32 KiB and matches of every length from 3 to 258.

## Nightly runs

`.github/workflows/nightly-property.yml` runs the whole suite ten times with `METAMON_RUNS_MULTIPLIER=10` and `PACKKIT_PROPERTY_SEED=random`, so each pass draws new seeds. A failure report prints its seed; rerun with `PACKKIT_PROPERTY_SEED=<seed>` and keep the case as a regression test.

## Coverage

`gleam run -m metamon/mutation -- coverage` runs the Erlang tests with every module under `src/` measured by Erlang's `cover` and writes `build/coverage/lcov.info` with the line numbers of the Gleam source. It needs Gleam 1.19 or later, newer than the 1.14 lane of CI. `.github/workflows/coverage.yml` runs it on pull requests and pushes to main and reports it with octocov; the badge comes from nao1215/octocovs-central-repo. `just coverage` runs it locally. On 2026-11-28 it reached 83.6% of lines (8229 of 9846).

## Mutation testing

`gleam run -m metamon/mutation -- run` changes one operator, `!` or boolean literal in a module under `src/` at a time and runs `gleam test --target erlang` on each change; `gleam run -m metamon/mutation -- gate` then fails on a survivor that `doc/mutation/baseline.json` does not list. `src/packkit/internal/brotli_dictionary.gleam`, a generated table, is left out. `.github/workflows/mutation.yml` mutates the modules a pull request or push changes and runs the gate; the weekly run mutates every module in 16 parts that take about 170 minutes each. `just mutation` and `just mutation-record` run the same steps locally.

The baseline comes from a full run on CI with the fixed seed (2026-11-30, run 46351804433), updated on 2026-12-23 after a refactor of the internals. That update did not run every mutant: it carries over the CI result of each mutant whose module, function and line text are unchanged, and ran the rest on a developer machine, together with the killed mutants of every function whose body changed. The next full run on CI replaces it. To record a new one, download the `mutation-results` artifact of a weekly run to `build/mutation/results.json` and run `just mutation-record`, which also rewrites the table below. A loaded machine can time out tests that pass on CI, so record the baseline from a CI run.

The tests must pick the same inputs on every run, or the gate fails on code that has not changed. Until 2026-11-30 the metamon tests drew a new seed each run: a mutant that only some random inputs reach was killed in one weekly run and lived in the next, and the run of 2026-11-29 (46223800774) had 27 mutants with the opposite verdict to the baseline, 12 of them new survivors. The fixed seed in `property_config.gleam` removed that, and tests that kill those 12 directly were added: `bcj_test.gleam`, the RFC tables in `internal_fse_test.gleam`, the FSE_Compressed_Mode round trip and size check in `zstd_fse_modes_test.gleam`, the word-text size check in `brotli_encode_test.gleam`, the code-length overruns in `length_field_test.gleam` and the early match in `internal_lzma_test.gleam`. Changing the seed, a generator or a property changes which mutants die, so record the baseline again after such a change. That run left six survivors the random seeds used to kill; tests added after it kill five of them (the xz varint at 128, a DEFLATE match at exactly 32 KiB, zstd literal lengths 40 and 48, an HMAC-SHA1 key of exactly 64 bytes), and the baseline still lists them as lived until the next recording. The sixth, `raw >= u32_bound` to `>` in `lzma.shift_low_left_byte`, differs only when the range coder's low register is exactly 2^24 before a shift; no input that reaches it is known, so it stays in the baseline.

<!-- mutation:start -->
| Module | Killed | Lived | Timed out | Score |
|---|---:|---:|---:|---:|
| `packkit` | 14 | 4 | 0 | 77.8% |
| `packkit/archive` | 1 | 0 | 0 | 100.0% |
| `packkit/gzip` | 14 | 13 | 0 | 51.9% |
| `packkit/internal/aes` | 12 | 1 | 0 | 92.3% |
| `packkit/internal/ar` | 19 | 7 | 0 | 73.1% |
| `packkit/internal/bcj` | 61 | 82 | 0 | 42.7% |
| `packkit/internal/bcj2` | 14 | 13 | 0 | 51.9% |
| `packkit/internal/brotli` | 243 | 117 | 0 | 67.5% |
| `packkit/internal/brotli_context` | 3 | 0 | 0 | 100.0% |
| `packkit/internal/brotli_transform` | 1 | 11 | 0 | 8.3% |
| `packkit/internal/bytes` | 17 | 7 | 0 | 70.8% |
| `packkit/internal/bzip2` | 131 | 39 | 1 | 77.2% |
| `packkit/internal/checksum` | 51 | 7 | 0 | 87.9% |
| `packkit/internal/cpio` | 31 | 10 | 0 | 75.6% |
| `packkit/internal/deflate` | 257 | 53 | 0 | 82.9% |
| `packkit/internal/entry` | 8 | 3 | 0 | 72.7% |
| `packkit/internal/fse` | 69 | 12 | 0 | 85.2% |
| `packkit/internal/huf` | 58 | 18 | 0 | 76.3% |
| `packkit/internal/lz4` | 27 | 21 | 0 | 56.3% |
| `packkit/internal/lz77` | 30 | 18 | 0 | 62.5% |
| `packkit/internal/lzma` | 179 | 46 | 3 | 79.8% |
| `packkit/internal/lzw` | 33 | 29 | 0 | 53.2% |
| `packkit/internal/snappy` | 21 | 41 | 0 | 33.9% |
| `packkit/internal/tar` | 34 | 22 | 0 | 60.7% |
| `packkit/internal/xxh32` | 10 | 0 | 0 | 100.0% |
| `packkit/internal/xz` | 67 | 19 | 0 | 77.9% |
| `packkit/internal/zlib` | 9 | 0 | 0 | 100.0% |
| `packkit/internal/zstd` | 171 | 118 | 0 | 59.2% |
| `packkit/seven_z` | 149 | 89 | 0 | 62.6% |
| `packkit/zip` | 103 | 141 | 0 | 42.2% |
| all | 1837 | 941 | 4 | 66.2% |
<!-- mutation:end -->
