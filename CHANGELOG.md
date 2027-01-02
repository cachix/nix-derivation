# Changelog

All notable changes to this project are documented in this file.

## [0.8.2] - 2027-01-02

### Added

- Expand output placeholders in builder arguments, environment names and
  binary values with `OutputRewrites`. Its `bindings` iterator supplies the
  variable name, filename and contents for each `passAsFile` entry.
- Redirect known output hashes to scratch hashes during rebuilds with
  `OutputRewrites::for_derivation` and the structured attribute file helpers.
- Convert the base of a `SingleDerivedPath` or `DerivedPath` with
  `try_map_base`. Iterate over grouped output requests in a dynamic input
  tree with `InputDerivation::requests`.

### Changed

- Structured attribute file helpers now reject scratch paths that rename
  an output with a known store path. Both these helpers and
  `OutputRewrites::for_derivation` reject chains and cycles of hash redirects.

## [0.8.1] - 2027-01-02

### Added

- `DerivationBuilder::render` returns a `RenderedDerivation` with the complete
  input set. Stores can load input hashes asynchronously before finishing
  the recipe with `try_build_with_input_hashes`.

## [0.8.0] - 2027-01-02

### Breaking changes

- `DerivationBuilder` stores the executable and arguments as
  `BuilderValue<String>` and environment values as `BuilderValue<Vec<u8>>`.
  The corresponding getters and mutable accessors now expose these types.
  Use `.into()` when inserting literals or tracked arguments directly.

### Added

- Accept `Argument` in builder constructors, `executable`, `argument` and
  `environment`. Build methods render the final values, validate output
  references and merge dependencies with explicit inputs before hashing.
- Add `InputDerivation::insert_output_chain` to merge nested output requests.
- Parse structured graph roots with `StructuredAttrs::export_references_graph`,
  including nested arrays, duplicate paths and subpaths.

### Performance

- Avoid recomputing fixed output paths during parsing and reduce allocations
  when reading ATerm maps.

## [0.7.0] - 2026-12-29

### Breaking changes

- Replace the optional `antithesis` feature and `antithesis-driver` binary
  with Proptest integration tests. Run `cargo test --test properties` to
  exercise generated recipes, mutated fixtures and arbitrary bytes locally.
- `DerivationBuilder::outputs` and `outputs_mut` now expose `OutputSpec`.
  Use `OutputSpec::InputAddressed` for outputs whose paths depend on the
  recipe. The builder still accepts an `Output` through `.output()`.
- `DrvOutput::new`, `SingleDerivedPath::<String>::parse` and `parse_legacy`
  now return `Result`. A `DrvOutput` requires a derivation store path.
  Parsers check output names and limit dynamic chains to 256 generated
  derivations followed by a final selection.
- `SingleDerivedPath::Built` takes an `OutputName`. `DerivedPath::Built`
  takes `OutputSelection::All` or `OutputSelection::named(names)?`.
  Named selections are nonempty, deduplicated and sorted, so equality
  and hashing now agree with canonical rendering.
- `resolve_dynamic_inputs` checks that all requested outputs are supplied
  and that the source set matches them. Missing, conflicting or undeclared
  resolutions return errors.

### Added

- Add `derivation_type`, `resolved_output` and `iter_resolved_outputs` to
  inspect a derivation without constructing an owned output map.
- Add `ValidatedDerivation::try_resolve_dynamic_inputs` to resolve output
  chains through a fallible callback and derive the source set automatically.
- Report missing input hashes, missing dynamic outputs, mixed output types,
  incorrect output paths and missing or incorrect environment bindings with
  specific error variants.
- Implement `std::io::Write` for `NixHasher` and expose the digest algorithm
  and borrowed bytes on `CAHash`.
- Add `Derivation::structured_attrs_files_with_reference_graphs`, which
  writes `.attrs.json` and `.attrs.sh` for structured attributes that use
  `exportReferencesGraph`, given each graph's closure from the caller.
  Use `structured_attrs_files_with_paths_and_graphs` to also supply scratch
  output paths.

### Changed

- Ignore an `exportReferencesGraph` structured attribute that is not an
  object when generating the structured files, as Nix does, instead of
  returning an error.
- Stream ATerms and store-path fingerprints into hashers, borrow store-path
  bytes and requested output sets, and replace placeholders in one pass
  per field. Extend the corpus benchmark to cover these operations and JSON.
- Validate structured attributes without building the value tree. Preserve
  the original JSON bytes in both formats and share lazy caches across clones.

### Fixed

- Reject fixed outputs whose paths cannot be serialized, reserved `__json`
  output bindings, invalid content-address algorithms during validation,
  and fields that cannot round-trip through Nix's unescaped ATerm syntax.
- Treat Serde's private marker strings as ordinary structured attribute keys.
  Preserve floating-point values across parsing and canonicalization, including
  when another dependency enables `serde_json/arbitrary_precision`.
- Recalculate output paths and generated environment entries after edits.
  Skip unnecessary input hash lookups when validating deferred outputs.
- Preserve separators in custom store directories when parsing derived paths.
  Escape replacement paths correctly in structured JSON and preserve binary
  environment values during input resolution.
- Reject conflicting paths for a shared output placeholder.

## [0.6.1] - 2026-09-04

### Added

- Add `NixHasher` and `hash_bytes` for incremental and one-shot BLAKE3, MD5,
  SHA-1, SHA-256, and SHA-512 content hashing.

## [0.6.0] - 2026-09-04

### Added

- Parse and serialize Nix derivation JSON format version 4, including every
  output form, recursive dynamic inputs, structured attributes, configured
  logical stores, and Nix-compatible store-path and hash rendering.
- Support BLAKE3 hashes in derivations, content addresses, and store-path
  construction.

## [0.5.0] - 2026-09-04

### Added

- Add generic `SingleDerivedPath` and `DerivedPath` models with typed,
  store-aware parsing and rendering, legacy separator support, and a string
  representation for transport boundaries. Their `serde` serialization uses
  Nix's JSON representation.
- Add the `DrvOutput` identity for a named derivation output, including Nix's
  basename and store-aware absolute parse and render forms and JSON output.

## [0.4.0] - 2026-08-23

### Added

- Add `store_path::downstream_placeholder`, a typed, validated implementation
  of Nix 2.35 downstream dynamic-output placeholders.
- Add `ValidatedDerivation` queries for dynamic-derivation participation,
  required system features, and `exportReferencesGraph` declarations.
- Add typed dynamic-input resolution APIs that reproduce Nix's pure rewrite
  step across builders, arguments, environment keys and values, and structured
  attributes.

## [0.3.0] - 2026-08-11

### Added

- Add `StoreDir` and store-aware parsing, rendering, path-construction, builder,
  and validated-derivation APIs for non-default logical store directories such
  as Guix's `/gnu/store`.
- Add an opt-in Antithesis workload that exercises parsing, serialization,
  validation, structured attributes, and store-path round trips with mutated
  and arbitrary inputs.
- Add Guix fixtures and parity tests covering alternate-store derivation paths,
  outputs, inputs, structured attributes, placeholders, and ATerm escaping.

### Changed

- Carry the configured store directory through derivation serialization,
  hashing, output calculation, and structured-attribute generation while
  preserving the existing `/nix/store` APIs as default-store wrappers.

## [0.2.0] - 2026-08-10

### Breaking changes

- Replace `hash_derivation_modulo` and `try_hash_derivation_modulo` with
  type-directed input-identity and output-path hashing APIs. The new
  `DerivationModuloHash`, `InputDerivationHash`, and `OutputPathHash` types make
  fixed-output and deferred hashes explicit and align the behavior with Nix's
  intermediate-derivation model.
- Rename `HashDerivationError` to `InputResolutionError` and allow input hash
  resolvers to return typed `InputDerivationHash` values. Raw `[u8; 32]` values
  remain accepted as regular input-addressed hashes.
- Strengthen hash and content-address APIs with public `HashAlgorithm` and
  `ContentAddressMethod` types. This renames `NixHash::from_algo_and_digest` to
  `from_algorithm_and_digest` and `NixHash::algo` to `algorithm`, and changes
  the corresponding `CAHash` constructors and accessors to use typed values.
- Change store-path constructors to accept validated `StorePath` references
  instead of path strings, and make `build_output_path` accept a
  `DerivationModuloHash`.
- Mark public error enums as non-exhaustive and update hash and store-path error
  variants to carry the new typed values.

### Added

- Add `DerivationBuilder::input_addressed_output` and read-only accessors for
  every accumulated builder field.
- Add parsing and display implementations for hash algorithms, content-address
  methods, Nix hashes, and content addresses.
- Add differential tests for derivation-modulo hashing and Nix 2.34 parity,
  including fixed-output, content-addressed, and dynamic derivations.

### Changed

- Match Nix's derivation-modulo hashing semantics for fixed-output identities,
  output-name merging, and unresolved dynamic or content-addressed inputs.
- Validate structured attributes without eagerly materializing their JSON value
  tree, cache the sorted representation on first use, and generate structured
  attribute files without cloning the full object.
- Reduce allocations and copies in ATerm serialization, structured-attribute
  output substitution, and Nix base32 encoding.
- Expand API documentation and update benchmark methodology and results.

## [0.1.0] - 2026-08-09

- Initial release.

[0.8.2]: https://github.com/cachix/nix-derivation/releases/tag/0.8.2
[0.8.1]: https://github.com/cachix/nix-derivation/releases/tag/0.8.1
[0.8.0]: https://github.com/cachix/nix-derivation/releases/tag/0.8.0
[0.7.0]: https://github.com/cachix/nix-derivation/releases/tag/0.7.0
[0.6.1]: https://github.com/cachix/nix-derivation/releases/tag/0.6.1
[0.6.0]: https://github.com/cachix/nix-derivation/releases/tag/0.6.0
[0.5.0]: https://github.com/cachix/nix-derivation/releases/tag/0.5.0
[0.4.0]: https://github.com/cachix/nix-derivation/releases/tag/0.4.0
[0.3.0]: https://github.com/cachix/nix-derivation/releases/tag/0.3.0
[0.2.0]: https://github.com/cachix/nix-derivation/releases/tag/0.2.0
[0.1.0]: https://crates.io/crates/nix-derivation/0.1.0
