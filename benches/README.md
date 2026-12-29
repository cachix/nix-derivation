# Benchmarks

## Compare Nix and `nix-derivation`

Run the comparison from a repository checkout on Linux with `nix-shell` available.

```sh
./benches/compare.sh --check
./benches/compare.sh > comparison.md
```

The first command checks all eight inputs without timing them. The second
repeats those checks before measuring and writes two Markdown tables to
standard output. A mismatch stops the run before any table is printed.
Diagnostics go to standard error. Each completed timing run replaces
`target/compare/samples.csv` with its per-operation CPU times in microseconds.

The first run downloads the pinned tools, two upstream fixtures and the
Rust dependencies. The Nix shell builds the C++ driver against Nix 2.35.6.
The launcher uses one build job and pins both drivers to the first
allowed logical CPU. To choose another, run
`taskset -c 3 ./benches/compare.sh` with an available CPU number.

The Rust driver has its own Cargo manifest and lockfile. It benchmarks the
local checkout, including uncommitted changes. After bumping the crate
version, refresh its entry with
`cargo update --manifest-path benches/compare/Cargo.toml -p nix-derivation`.

## Rust-only benchmarks

These commands work without Nix. Both warm up each operation for 250 ms
and report the median of seven 300 ms samples.

```sh
cargo bench --bench parse
cargo bench --bench corpus
```

## 0.7.0 results

We measured [`nix-derivation` 0.7.0][release] on 2026-12-29 on a shared
AMD Ryzen 7 7840S running Linux. Each comparison ran the implementations
one at a time on the same logical CPU.

### Nix 2.35.6 vs. `nix-derivation` 0.7.0

The [README tables](../README.md#benchmarks) compare in-memory library calls.
We used the original [`hello.drv` and `firefox.drv` files][nix-fixtures] from
Nix 2.34.4, the [generated 64 KiB ATerm](support/fixture.rs) and all five
[corpus fixtures](corpus/README.md). Each driver received the same bytes and
derivation name. Before timing we checked that both produced the same
canonical bytes and that a second round trip preserved those bytes.

The C++ driver used Clang 21.1.8 with `-O3 -DNDEBUG`, the packaged Nix 2.35.6
libraries and a dummy store. The Rust driver used Rust 1.99.1 in release
mode. As in [Nix's parser benchmark][nix-benchmark], each Nix parse constructs
the owned `std::string` that `parseDerivation` takes. Rust's
`Derivation::from_aterm_bytes` borrows the input. Both serializers allocate
a fresh output buffer.

We timed three operations independently. Each round trip parses a fresh
derivation and serializes it once. The serialization-only loop reuses a
previously serialized derivation. This distinction matters for structured
attributes because the first write in Rust builds and sorts the JSON tree.

Both drivers warm up each operation for 100 iterations and divide the
process CPU time (`CLOCK_PROCESS_CPUTIME_ID`) for the timed loop by its
iteration count. This excludes process startup, file I/O and store initialization.
We alternated which library ran first over eight pairs of runs. Each ratio
divides the unrounded median Nix CPU time by the unrounded Rust median.
These results apply only to in-memory ATerm processing.

| Input | Parse iterations | Serialize iterations | Round trips |
| --- | ---: | ---: | ---: |
| `hello.drv` | 8,000 | 20,000 | 4,000 |
| `firefox.drv` | 1,000 | 3,000 | 600 |
| Generated 64 KiB | 600 | 1,100 | 400 |
| Structured attributes | 1,000 | 2,000 | 600 |
| 128 source paths | 1,200 | 3,000 | 800 |
| Fixed output | 7,000 | 10,000 | 4,500 |
| Escaped strings | 10,000 | 16,000 | 6,000 |
| Dynamic derivation | 10,000 | 16,000 | 6,000 |

### Rust corpus timings

The standalone Cargo benchmarks below used Rust 1.97.1 and measured wall
time, including scheduling delays. Their values can differ from the CPU
times above.

| ATerm fixture | Bytes | Parse | Parse + first write | Write (warm) | Modulo hash |
| --- | ---: | ---: | ---: | ---: | ---: |
| Structured attributes | 4,196 | 42.90 µs | 142.94 µs | 12.13 µs | 28.61 µs |
| 128 source paths | 15,707 | 39.07 µs | 57.07 µs | 12.16 µs | 28.22 µs |
| Fixed output | 514 | 3.85 µs | 6.41 µs | 2.54 µs | 2.67 µs |
| Escaped strings | 486 | 4.23 µs | 6.12 µs | 2.93 µs | 3.74 µs |
| Dynamic derivation | 255 | 3.90 µs | 4.41 µs | 2.16 µs | n/a |

The first write builds and sorts any structured JSON. Warm writes reuse
the cached JSON bytes. The dynamic fixture has no outputs to hash.

### Generated ATerms

| Bytes | Parse | Serialize | Output path hash |
| ---: | ---: | ---: | ---: |
| 1,764 | 4.99 µs | 3.00 µs | 6.87 µs |
| 16,026 | 27.44 µs | 11.61 µs | 41.35 µs |
| 65,536 | 120.44 µs | 33.40 µs | 121.42 µs |

### Additional corpus operations

| Operation | Input | Median time |
| --- | --- | ---: |
| Parse JSON v4 | Structured attributes | 57.78 µs |
| Write JSON v4 | Structured attributes | 12.40 µs |
| Compute `.drv` path | 128 source paths | 41.82 µs |
| Compute `.drv` path | Dynamic derivation | 3.19 µs |
| Compute output path hash | 128 input derivations | 45.65 µs |
| Clone and resolve | 128 dynamic inputs and a 64 KiB environment value | 546.09 µs |

### Comparing 0.6.1, 0.7.0 and Nix 2.34.4

In a separate session we used the same two Nix fixtures and the generated
64 KiB input with Nix 2.34.4. All three implementations produced identical
canonical bytes.

We built [0.6.1][previous] and [0.7.0][release] in release mode with Rust
1.97.1 and matching versions of shared dependencies. The C++ driver used the same
compiler and flags as above and linked against Nix 2.34.4.

Each process warmed up for 100 operations before enabling `perf stat` for
the loop. The first seven runs measured user-space CPU cycles (`cycles:u`).
The next seven also counted retired instructions (`instructions:u`). The
implementation order varied across runs.

| Input | Parse iterations | Serialize iterations |
| --- | ---: | ---: |
| `hello.drv` | 8,000 | 20,000 |
| `firefox.drv` | 1,300 | 5,000 |
| Generated 64 KiB | 800 | 1,600 |

The following table reports **thousands of user-space instructions per operation**,
using the median of the seven runs that counted instructions.

| Operation | Input | 0.6.1 | 0.7.0 | Nix 2.34.4 |
| --- | --- | ---: | ---: | ---: |
| Parse | `hello.drv` | 75.5 | 75.6 | 109.7 |
| Parse | `firefox.drv` | 370.2 | 374.4 | 1,762.9 |
| Parse | Generated 64 KiB | 1,043.9 | 1,044.5 | 1,293.8 |
| Serialize | `hello.drv` | 29.9 | 28.6 | 57.7 |
| Serialize | `firefox.drv` | 142.7 | 136.1 | 830.7 |
| Serialize | Generated 64 KiB | 405.3 | 407.4 | 1,804.5 |

The next table shows **thousands of user-space CPU cycles per operation** across
all 14 runs. Each cell gives the median and the observed range. The ranges
for 0.6.1 and 0.7.0 overlap in every case, so these runs cannot establish
a consistent speed difference between the two releases.

| Operation | Input | 0.6.1 | 0.7.0 | Nix 2.34.4 |
| --- | --- | ---: | ---: | ---: |
| Parse | `hello.drv` | 26.7 (20.1 to 31.1) | 27.9 (20.2 to 32.6) | 40.4 (31.8 to 54.7) |
| Parse | `firefox.drv` | 131.1 (99.8 to 146.1) | 142.1 (97.7 to 155.4) | 622.2 (481.0 to 789.4) |
| Parse | Generated 64 KiB | 393.9 (260.3 to 427.5) | 387.3 (254.0 to 419.8) | 493.5 (308.1 to 515.2) |
| Serialize | `hello.drv` | 9.0 (6.0 to 10.1) | 8.7 (5.6 to 9.6) | 20.7 (12.1 to 22.6) |
| Serialize | `firefox.drv` | 41.8 (29.9 to 48.3) | 41.0 (29.3 to 48.9) | 303.3 (221.6 to 357.5) |
| Serialize | Generated 64 KiB | 133.0 (82.1 to 142.1) | 128.0 (79.2 to 138.1) | 569.9 (377.1 to 598.6) |

### Allocations

A separate run counted calls to the Rust system allocator, including
reallocations, for one operation after warming up. Setup was outside the
count. The last row includes cloning the derivation and its precomputed
resolutions for 128 outputs with a 64 KiB environment value.

| Operation | 0.6.1 calls | 0.7.0 calls |
| --- | ---: | ---: |
| Parse an ATerm with 128 source paths | 300 | 171 |
| Compute its `.drv` path | 927 | 16 |
| Hash a recipe with 128 input derivations | 405 | 21 |
| Parse JSON v4 with structured attributes | 530 | 24 |
| Clone and resolve 128 dynamic inputs | 21,112 | 4,370 |

## Choosing a benchmark

[`parse`](parse.rs) measures parsing, serialization, and output-path hashing
on generated ATerms. The two smaller inputs match the sizes of the files in
[Nix's parser benchmark][nix-benchmark] (1,764 and 16,026 bytes). The 64 KiB
case stresses parsing and sorting many environment entries.

[`corpus`](corpus.rs) uses [Nix fixtures](corpus/README.md) with structured
attributes, 128 input sources, a fixed output, escaped strings, and recursive
dynamic inputs. It checks canonical byte round trips before timing each
fixture. The [corpus tests](../tests/corpus.rs) also run under `cargo test`.

- **Parse + first serialize** starts with a fresh derivation each time.
  The first serialization builds and sorts the structured JSON tree.
- **Serialize (warm)** reuses a parsed derivation with its canonical JSON
  already cached.
- **Modulo hash** measures `hash_input_derivation_modulo` for the fixed
  output and `hash_output_path_modulo` for the other hashable fixtures.

## Historical results

These measurements predate 0.7.0. They were [recorded on 2026-08-10][snapshot]
on an AMD Ryzen 7 7840S with each process pinned to the same CPU core.

### Corpus timings

Each operation ran for seven samples.

| Case | Bytes | Parse | Parse + first serialize | Serialize (warm) | Hash with outputs hidden |
| --- | ---: | ---: | ---: | ---: | ---: |
| structured attrs | 4,196 | 26.55 µs | 116.43 µs | 9.60 µs | 22.59 µs |
| 128 inputs | 15,707 | 27.85 µs | 39.17 µs | 8.60 µs | 26.89 µs |
| fixed output | 514 | 4.73 µs | 6.21 µs | 3.07 µs | 2.85 µs |
| escaped strings | 486 | 4.11 µs | 5.00 µs | 2.42 µs | 3.86 µs |
| dynamic derivation | 255 | 4.07 µs | 4.59 µs | 2.00 µs | n/a[^dynamic-hash] |

[^dynamic-hash]: This Nix parser fixture has no outputs, so it cannot be
    hashed as a build recipe.

### Nix, Lix, and Snix comparison

The table shows thousands of CPU cycles per operation. Lower values are
faster. Each operation ran for a fixed iteration count under `perf stat`.
The figures are medians from three runs.

This comparison used Nix's [actual `hello.drv` and `firefox.drv` files][nix-fixtures]
and a generated 64 KiB ATerm with 96-byte environment values. Each supported
input had to serialize identically after a second parse and serialization.

| Operation | Case | Bytes | `nix-derivation` | Nix | Lix | Snix |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| parse | Nix hello | 1,764 | **25.13** | 32.16 | 39.90 | n/a[^snix] |
| parse | Nix Firefox | 16,026 | **100.66** | 485.93 | 109.59 | n/a[^snix] |
| parse | generated stress | 65,536 | **258.76** | 304.75 | 557.76 | 1,578.23 |
| serialize | Nix hello | 1,764 | **5.01** | 12.47 | 23.73 | n/a[^snix] |
| serialize | Nix Firefox | 16,026 | **31.59** | 196.27 | 59.47 | n/a[^snix] |
| serialize | generated stress | 65,536 | **80.89** | 390.00 | 425.09 | 427.72 |

[^snix]: The Nix fixtures reuse the placeholder digest `aaaa...` for distinct
    paths. Snix rejected them as duplicate sources.

### Measurement conditions

- Both Rust implementations used `rustc 1.95.0`, release optimization, and
  the default system allocator. The Snix revision was `d048106f03`.
- The C++ drivers used Clang 21.1.8 with `-O3` and linked the packaged release
  libraries for Nix 2.34.4 and Lix 2.95.2. The Nix driver used `-DNDEBUG`.
  Lix required assertions to stay enabled.
- Parsing included construction of the owned `std::string` required by the
  C++ APIs. The Rust APIs borrowed the input bytes. `nix-derivation` validated
  structured JSON during parsing. Lix treated `__json` as opaque.
- Serialization started from a parsed value and returned a newly allocated
  byte string. The comparison covered traditional ATerms only.

[nix-benchmark]: https://github.com/NixOS/nix/blob/2.34.4/src/libstore-tests/derivation-parser-bench.cc
[nix-fixtures]: https://github.com/NixOS/nix/tree/2.34.4/src/libstore-tests/data/derivation
[previous]: https://github.com/cachix/nix-derivation/tree/0.6.1
[release]: https://github.com/cachix/nix-derivation/commit/d6d36e1ded6ab8846ee8bd49c2852e5be58e12bf
[snapshot]: https://github.com/cachix/nix-derivation/commit/543fcd10e9eee205ed882e86c70642e3792a479d
