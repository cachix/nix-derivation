# nix-derivation

Read, write, and hash Nix derivations in safe Rust. Calculate store paths
without installing Nix or linking to its C++ libraries.

[API reference](https://docs.rs/nix-derivation) · [Benchmarks](#benchmarks) · [Changelog](CHANGELOG.md) · [Migrating from 0.7](#migrating-from-07)

## Quick start

```toml
[dependencies]
nix-derivation = "0.8"
```

Create a derivation, serialize it in the `.drv` format, and check that reading
it back produces the same store path. This example runs entirely in memory.

```rust
use nix_derivation::{DerivationBuilder, Error, ValidatedDerivation};

fn main() -> Result<(), Error> {
    let drv = DerivationBuilder::new("hello", "x86_64-linux", "/bin/sh")
        .input_addressed_output("out")
        .argument("-c")
        .argument("printf hello > $out")
        .build()?;

    let bytes = drv.to_aterm_bytes();
    let parsed = ValidatedDerivation::from_aterm_bytes(&bytes, "hello")?;
    assert_eq!(parsed.drv_path(), drv.drv_path());
    println!("{}", parsed.drv_path());
    Ok(())
}
```

ATerm has no dedicated field for the derivation name. For a file named
`/nix/store/<hash>-hello.drv`, pass `"hello"` as the second argument.

## Reading and writing

Parsing into a `Derivation` lets you inspect a recipe even if it breaks a
build rule, such as having no outputs. Call `validate()` to check the rules
or `into_validated()` to get a `ValidatedDerivation`.

| Format | Parse | Serialize to bytes | Stream to a writer |
| --- | --- | --- | --- |
| ATerm (`.drv`) | `Derivation::from_aterm_bytes(bytes, name)` | `to_aterm_bytes()` | `write_aterm(writer)` |
| Nix JSON v4 | `Derivation::from_json_bytes(bytes)` | `to_json_bytes()` | `write_json(writer)` |

The ATerm writer uses Nix's canonical ordering and escaping. It supports both
`Derive` and `DrvWithVersion("xp-dyn-drv", ...)`. Environment values can hold
arbitrary bytes in ATerm. JSON requires UTF-8 and stores paths as basenames.

## Working with derivations

### Outputs and store paths

`DerivationBuilder::build()` calculates input-addressed paths and sets the
matching environment entries. To edit a recipe, call `into_builder()`, make
your changes, and build it again. The crate also supports fixed and floating
content-addressed outputs, deferred outputs, and impure outputs.

Use `derivation_type()` to classify a recipe and `resolved_output(name)` to
inspect a single output. `iter_resolved_outputs()` visits outputs in name
order. A path can be unknown even when the output is declared. Use
`resolved_outputs()` when you need an owned map.

The default store is `/nix/store`. The logical store directory affects path
hashes, so use the same `StoreDir` for construction, parsing, and rendering.

```rust
use nix_derivation::{DerivationBuilder, Error, StoreDir};

fn main() -> Result<(), Error> {
    let store = StoreDir::new("/gnu/store")?;
    let drv = DerivationBuilder::new_in_store(store.clone(), "hello", "x86_64-linux", "/bin/sh")
        .input_addressed_output("out")
        .build()?;

    for (name, output) in drv.iter_resolved_outputs() {
        if let Some(path) = output.path {
            println!("{name} = {}", store.render_path(&path));
        }
    }
    Ok(())
}
```

### Arguments with dependencies

Pass an `Argument` wherever the builder accepts an executable, command
argument or environment value. At build time the builder renders the final
values and records their dependencies. You can refer to an output before
declaring it.

```rust
use nix_derivation::{Argument, DerivationBuilder, Error, StorePath};

fn main() -> Result<(), Error> {
    let source = StorePath::from_parts([1; 20], "source")?;
    let tools = StorePath::from_parts([2; 20], "tools")?;
    let cp = Argument::source(tools).suffix("/bin/cp");
    let drv = DerivationBuilder::new("copy", "x86_64-linux", cp)
        .argument(Argument::source(source.clone()).suffix("/data"))
        .argument(Argument::output("out"))
        .environment("LC_ALL", "C")
        .input_addressed_output("out")
        .build()?;
    assert!(drv.input_sources().contains(&source));
    Ok(())
}
```

Use `.prefix("-I").suffix("/include")` to turn an output into a compiler
flag, or `Argument::concat` to combine several dependencies.

| What you have | Argument |
| --- | --- |
| Validated producer in the same logical store | `Argument::from_output(&producer, "dev")?` |
| Derivation path and an unresolved output | `Argument::input(drv_path, "out")` |
| Derivation path and a declared output path | `Argument::input(drv_path, "dev").with_path(path)` |
| Output of a generated derivation | `Argument::input_chain(drv_path, ["generated", "dev"])` |

`from_output` checks the producer for the named output immediately. It uses
the declared path when available and a downstream placeholder otherwise.
Supply input hashes as described below.

At build time, tracked requests merge with explicit inputs regardless of
declaration order. Replacing a value drops its pending dependencies.
Use `InputDerivation::insert_output_chain` to merge a request directly.

### Preparing arguments and environment variables for execution

Once the builder's output destinations are known, construct
`OutputRewrites::for_derivation(&drv, &paths)?` with a `BTreeMap<String, StorePath>`
containing a destination for every output. Include scratch paths for floating
outputs. When redirecting a known output during a rebuild, keep its store path
name and change only the hash. Choose a scratch hash that is not itself
redirected. Nix replaces the original hash wherever it occurs, including
outside full paths.

- `argument` expands output placeholders and redirects known hashes in one argument.
- `bindings` consumes an ordinary environment map and yields `BuilderBinding`
  entries in original key order. It selects `passAsFile` entries and hashes
  their original names before expanding variable names and values. If `file`
  is present, write the bytes to that basename in the build directory and
  set the variable to the file's path.

For placeholder expansion alone, use `OutputRewrites::new(&store, &paths)?`.
It preserves unknown placeholders and expands each match once.
For structured attributes, use the same paths for argument expansion and
`structured_attrs_files_with_output_paths`. Structured files take the place
of ordinary environment bindings.

### Input hashes and dynamic derivations

When an output path depends on other derivations, supply their
`InputDerivationHash` values from your store or dependency graph. Use
`build_with_input_hashes` to compute new paths or
`into_validated_with_input_hashes` to check existing ones. Both have
`try_` variants for fallible lookups. Validation skips lookups for deferred
outputs.

If your store loads inputs asynchronously, call `builder.render()?` first.
The resulting `RenderedDerivation` exposes the logical store directory and
all explicit and tracked inputs. Load the paths in `input_derivations().keys()`
and check `input_sources()` against your store.
Then call `try_build_with_input_hashes` on the same value to calculate
output paths using the loaded hashes. This renders the recipe only once.

- `hash_input_derivation_modulo` computes a derivation's identity as an input.
- `hash_output_path_modulo` returns `OutputPathHash::Ready` or
  `OutputPathHash::Deferred` for input-addressed or deferred outputs.
- `try_resolve_dynamic_inputs` takes a callback from `&SingleDerivedPath` to
  `Result<StorePath, E>`. It replaces placeholders and adds the selected
  outputs as source inputs. Dynamic inputs can nest up to 256 levels.

For read-only planning, `input.requests(&base)` walks an `InputDerivation`
and yields one `DerivedPath` per group of requested outputs. A chain like
`generator.drv^generated^dev,out` keeps both outputs together.
Use `request.try_map_base(|s| store.parse_path(s.as_bytes()))` to convert a
`DerivedPath<String>` into a `DerivedPath<StorePath>` while preserving the
chain and output selection. The same method works on `SingleDerivedPath`.

### Structured attributes

`structured_attrs()` exposes the `__json` object separately from the ordinary
environment. `raw_json()` preserves the original bytes. `canonical_json()`
returns the compact, sorted representation used in the ATerm.

After resolving dynamic inputs, `attrs.export_references_graph(&store)`
returns the distinct root paths for each graph in a structured declaration.
The caller checks that the roots belong to the input closure and expands
them using store metadata.

Use `structured_attrs_files()` to generate `.attrs.json` and `.attrs.sh`.
Supply scratch paths with `structured_attrs_files_with_output_paths` or
`exportReferencesGraph` closures with `structured_attrs_files_with_reference_graphs`.
Use `structured_attrs_files_with_paths_and_graphs` when you need both.

### Content hashing

`hash_bytes` and `NixHasher` support BLAKE3, MD5, SHA-1, SHA-256, and SHA-512.
`NixHasher` implements `std::io::Write`, so you can stream data into it with
`std::io::copy` or `write_aterm`. The crate supports flat, NAR, text, and Git
content addresses. You supply the bytes, including any NAR serialization.

The crate does not evaluate Nix expressions, execute builders, or access a
store database.

## Migrating from 0.7

Constructors, `.argument()` and `.environment()` still accept literals.
Use `.executable()` to replace the executable. All three build methods
render tracked values before resolving input hashes.

- Builder accessors for the executable and arguments now expose
  `BuilderValue<String>`. Environment entries use `BuilderValue<Vec<u8>>`.
  Match on `BuilderValue::Literal` or `BuilderValue::Tracked` to inspect them.
- When editing the collections directly, convert values with `.into()`,
  for example `builder.arguments_mut().push("--verbose".into())`.
- Builder input getters show explicit dependencies. Call `render()` to see
  the complete input set. Read the finished derivation for the rendered
  executable, arguments and environment.
  Calling `into_builder()` on a finished recipe preserves those inputs as
  explicit dependencies because the wire format stores no link to the
  values that introduced them.

## Migrating from 0.6

- Builder output maps now hold `OutputSpec`. Use `OutputSpec::InputAddressed`
  for calculated or deferred paths. The fluent `.output()` still accepts an
  `Output` and discards its previously calculated path.
- Handle the `Result` from `DrvOutput::new`, `SingleDerivedPath::<String>::parse`,
  and `parse_legacy`. A `DrvOutput` requires a `.drv` path.
- Construct `SingleDerivedPath::Built` with an `OutputName`. For
  `DerivedPath::Built`, replace output vectors with `OutputSelection::All` or
  `OutputSelection::named(["out", "dev"])?`.
- Precomputed `DynamicInputResolution` values must cover every requested
  output and supply exactly the corresponding sources. The callback API
  computes the source set for you.
- Update error matches to handle specific validation failures such as
  `Error::MissingInputHash`, `Error::MixedOutputTypes`, and `Error::OutputPathMismatch`.
- Replace the removed `antithesis` feature and driver with
  `cargo test --test properties`.

## Benchmarks

### Nix vs. `nix-derivation`

We measured the CPU time to parse a `.drv` file from memory and serialize
it back to ATerm. Both libraries produced identical canonical bytes on all
eight inputs. Each time is the median of eight runs on one logical CPU of
a shared AMD Ryzen 7 7840S running Linux.

| Input | Bytes | Nix 2.35.6 | `nix-derivation` 0.7.0 | Nix time / Rust time |
| --- | ---: | ---: | ---: | ---: |
| `hello.drv` | 1764 | 14.00 µs | 10.60 µs | 1.32× |
| `firefox.drv` | 16026 | 247.20 µs | 85.91 µs | 2.88× |
| Generated 64 KiB | 65536 | 233.64 µs | 148.44 µs | 1.57× |
| Structured attributes | 4196 | 240.74 µs | 118.42 µs | 2.03× |
| 128 source paths | 15707 | 209.00 µs | 44.12 µs | 4.74× |
| Fixed output | 514 | 4.51 µs | 4.81 µs | 0.94× |
| Escaped strings | 486 | 3.80 µs | 3.26 µs | 1.17× |
| Dynamic derivation | 255 | 2.23 µs | 1.89 µs | 1.18× |

`nix-derivation` used less median CPU time on seven of eight inputs.
For `firefox.drv`, Nix used **2.88× as much CPU time** for the round trip.
Nix had the lower median on the fixed-output fixture, where the lead
varied across runs.

### Parsing and serialization

These timings measure each operation separately. Serialization reuses a
parsed derivation, so it benefits from cached structured JSON. The round
trip above includes the cost of building that cache on the first write.

| Input | Nix parse | Rust parse | Nix serialize | Rust serialize |
| --- | ---: | ---: | ---: | ---: |
| `hello.drv` | 10.51 µs | 7.92 µs | 2.93 µs | 2.19 µs |
| `firefox.drv` | 161.75 µs | 37.86 µs | 80.97 µs | 8.75 µs |
| Generated 64 KiB | 143.72 µs | 108.36 µs | 99.91 µs | 33.27 µs |
| Structured attributes | 161.73 µs | 33.37 µs | 68.63 µs | 6.54 µs |
| 128 source paths | 161.75 µs | 31.78 µs | 39.20 µs | 12.49 µs |
| Fixed output | 1.83 µs | 3.32 µs | 2.42 µs | 1.26 µs |
| Escaped strings | 2.29 µs | 2.14 µs | 1.09 µs | 0.75 µs |
| Dynamic derivation | 1.62 µs | 1.45 µs | 0.27 µs | 0.22 µs |

Run `./benches/compare.sh` from a checkout on Linux with Nix installed to
generate both tables. Use `./benches/compare.sh --check` to verify the bytes
without timing. The [benchmark guide](benches/README.md) also covers the
Rust-only benchmarks, output hashing, allocation counts and earlier releases.

## Tests

`cargo test` runs the fixture and [property tests](tests/properties.rs).
With Nix installed, it also compares paths, hashes, and serialized derivations
against Nix in an isolated store. The fixtures cover Nix 2.34 ATerms and JSON
v4, plus Nix 2.35 dynamic output placeholders.

For a longer, reproducible run, set the case count and random seed.

```sh
PROPTEST_CASES=4096 PROPTEST_RNG_SEED=700 cargo test --test properties
```

[Proptest](https://docs.rs/proptest/) shrinks failures and saves seeds in
`tests/properties.proptest-regressions`. Commit the seeds with the fix so
future runs replay them.
