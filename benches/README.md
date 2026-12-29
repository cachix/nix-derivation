# Benchmarks

Run either benchmark from the repository root. Both warm up each operation
for 250 ms and report the median of seven 300 ms samples.

```sh
cargo bench --bench parse
cargo bench --bench corpus
```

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
- Additional cases cover JSON v4 reads and writes, `.drv` path construction,
  modulo hashing with 128 input derivations, and cloning and resolving 128
  dynamic inputs with a 64 KiB environment value.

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
[snapshot]: https://github.com/cachix/nix-derivation/commit/543fcd10e9eee205ed882e86c70642e3792a479d
