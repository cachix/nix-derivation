# nix-derivation

Read, write, and hash Nix derivations in safe Rust. Calculate store paths
without installing Nix or linking to its C++ libraries.

[API reference](https://docs.rs/nix-derivation) · [Changelog](CHANGELOG.md) · [Migrating from 0.6](#migrating-from-06)

## Quick start

```toml
[dependencies]
nix-derivation = "0.7"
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

### Input hashes and dynamic derivations

When an output path depends on other derivations, supply their
`InputDerivationHash` values from your store or dependency graph. Use
`build_with_input_hashes` to compute new paths or
`into_validated_with_input_hashes` to check existing ones. Both have
`try_` variants for fallible lookups. Validation skips lookups for deferred
outputs.

- `hash_input_derivation_modulo` computes a derivation's identity as an input.
- `hash_output_path_modulo` returns `OutputPathHash::Ready` or
  `OutputPathHash::Deferred` for input-addressed or deferred outputs.
- `try_resolve_dynamic_inputs` takes a callback from `&SingleDerivedPath` to
  `Result<StorePath, E>`. It replaces placeholders and adds the selected
  outputs as source inputs. Dynamic inputs can nest up to 256 levels.

### Structured attributes

`structured_attrs()` exposes the `__json` object separately from the ordinary
environment. `raw_json()` preserves the original bytes. `canonical_json()`
returns the compact, sorted representation used in the ATerm.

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

## Tests and benchmarks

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

See the [benchmark guide](benches/README.md) for commands, fixtures, and
historical comparisons with Nix, Lix, and Snix.
