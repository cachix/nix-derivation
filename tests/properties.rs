//! Generated, shrinkable checks for both valid recipes and damaged wire formats.

use nix_derivation::{
    CAHash, ContentAddressMethod, Derivation, DerivationBuilder, DerivedPath, Error, HashAlgorithm,
    InputDerivation, NixHasher, OutputSelection, OutputSpec, SingleDerivedPath, StoreDir,
    StorePath, StructuredAttrs, ValidatedDerivation, hash_bytes, nixbase32, store_path,
};
use proptest::collection::{btree_map, btree_set, vec};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::FileFailurePersistence;
use serde_json::Value;

fn store() -> impl Strategy<Value = StoreDir> {
    prop_oneof![
        Just(StoreDir::default()),
        Just(StoreDir::new("/").unwrap()),
        Just(StoreDir::new("/test^dir/!store").unwrap()),
        Just(StoreDir::new("/store with \"quotes\"/λ\\").unwrap()),
    ]
}

fn algorithm() -> impl Strategy<Value = HashAlgorithm> {
    use HashAlgorithm::*;
    prop::sample::select(vec![Blake3, Md5, Sha1, Sha256, Sha512])
}

fn output() -> impl Strategy<Value = OutputSpec> {
    use ContentAddressMethod::*;
    let address = prop_oneof![
        (Just(Flat), algorithm()),
        (Just(Nar), algorithm()),
        (Just(Git), Just(HashAlgorithm::Sha1)),
        (Just(Git), Just(HashAlgorithm::Sha256)),
        (Just(Text), Just(HashAlgorithm::Sha256)),
    ];
    (address, 0..4, any::<[u8; 32]>()).prop_map(|((method, hash_algorithm), kind, data)| match kind
    {
        0 => OutputSpec::InputAddressed,
        1 => {
            let hash = hash_bytes(hash_algorithm, &data);
            OutputSpec::Fixed(
                CAHash::from_parts(method, hash_algorithm, hash.digest_as_bytes()).unwrap(),
            )
        }
        2 => OutputSpec::Floating {
            method,
            hash_algorithm,
        },
        _ => OutputSpec::Impure {
            method,
            hash_algorithm,
        },
    })
}

fn text() -> impl Strategy<Value = String> {
    vec(
        prop_oneof![
            any::<char>(),
            prop::sample::select(vec!['\n', '\r', '\t', '"', '\\', '\0', 'λ'])
        ],
        0..20,
    )
    .prop_map(|chars| chars.into_iter().collect())
}

fn json_value() -> impl Strategy<Value = Value> {
    let scalar = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<u64>().prop_map(Value::from),
        any::<f64>().prop_map(Value::from),
        text().prop_map(Value::String),
    ];
    scalar.prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..4).prop_map(Value::Array),
            btree_map(text(), inner, 0..4).prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

// Even syntactically valid but unbuildable recipes must have a stable wire form.
fn check_derivation(drv: &Derivation) {
    let bytes = drv.to_aterm_bytes();
    let mut streamed = Vec::new();
    drv.write_aterm(&mut streamed).unwrap();
    assert_eq!(streamed, bytes);
    let parsed =
        Derivation::from_aterm_bytes_in(&bytes, drv.name(), drv.store_dir().clone()).unwrap();
    assert_eq!(&parsed, drv);
    assert_eq!(parsed.to_aterm_bytes(), bytes);
    let validated =
        ValidatedDerivation::from_aterm_bytes_in(&bytes, drv.name(), drv.store_dir().clone());
    assert_eq!(validated.is_ok(), drv.validate().is_ok());
    if drv
        .environment()
        .values()
        .any(|value| std::str::from_utf8(value).is_err())
    {
        assert!(matches!(
            drv.to_json_bytes(),
            Err(Error::InvalidUtf8 { .. })
        ));
        return;
    }
    let json = drv.to_json_bytes().unwrap();
    streamed.clear();
    drv.write_json(&mut streamed).unwrap();
    assert_eq!(streamed, json);
    let parsed = Derivation::from_json_bytes_in(&json, drv.store_dir().clone()).unwrap();
    assert_eq!(&parsed, drv);
    assert_eq!(parsed.to_json_bytes().unwrap(), json);
}

fn check_bytes(bytes: &[u8], name: &str) {
    if let Ok(drv) = Derivation::from_aterm_bytes(bytes, name) {
        check_derivation(&drv);
    }
    if let Ok(drv) = Derivation::from_json_bytes(bytes) {
        check_derivation(&drv);
    }
    if let Ok(attrs) = StructuredAttrs::from_json_bytes(bytes) {
        let canonical = attrs.canonical_json();
        let parsed = StructuredAttrs::from_json_bytes(canonical).unwrap();
        assert_eq!(parsed.canonical_json(), canonical);
    }
    if let Ok(path) = StorePath::from_absolute_path(bytes) {
        assert_eq!(path.to_absolute_path().as_bytes(), bytes);
        assert_eq!(
            StorePath::from_basename(path.to_basename().as_bytes()).unwrap(),
            path
        );
    }
}

const SEEDS: &[(&str, &[u8])] = &[
    ("minimal", br#"Derive([],[],[],"x","b",[],[])"#),
    (
        "bench-structured-attrs",
        include_bytes!("../benches/corpus/structured-attrs.drv"),
    ),
    (
        "bench-many-inputs",
        include_bytes!("../benches/corpus/many-inputs.drv"),
    ),
    (
        "bench-fixed-output",
        include_bytes!("../benches/corpus/fixed-output.drv"),
    ),
    (
        "bench-escapes",
        include_bytes!("../benches/corpus/escapes.drv"),
    ),
    (
        "dyn-dep-derivation",
        include_bytes!("../benches/corpus/dynamic-derivation.drv"),
    ),
    (
        "json",
        include_bytes!("fixtures/json-v4/input-addressed.json"),
    ),
    ("json", include_bytes!("fixtures/json-v4/fixed-output.json")),
    ("attrs", b"{}"),
    (
        "attrs",
        br#"{"array":[null,true,false,0,-0.0,1e-7],"nested":{"text":"line\nquote\""}}"#,
    ),
    (
        "attrs",
        br#"{"unicode":"lambda: \u03bb","large":1e20,"small":0.0001}"#,
    ),
    (
        "store",
        b"/nix/store/00000000000000000000000000000000-example",
    ),
    (
        "store",
        b"/nix/store/abcdfghijklmnpqrsvwxyz0123456789-name-with-dashes.drv",
    ),
];

#[test]
fn unmodified_seeds_exercise_their_parsers() {
    for &(name, bytes) in SEEDS {
        let bytes = bytes.strip_suffix(b"\n").unwrap_or(bytes);
        match name {
            "json" => check_derivation(&Derivation::from_json_bytes(bytes).unwrap()),
            "attrs" => {
                let attrs = StructuredAttrs::from_json_bytes(bytes).unwrap();
                let parsed = StructuredAttrs::from_json_bytes(attrs.canonical_json()).unwrap();
                assert_eq!(parsed, attrs);
            }
            "store" => {
                let path = StorePath::from_absolute_path(bytes).unwrap();
                assert_eq!(path.to_absolute_path().as_bytes(), bytes);
            }
            _ => check_derivation(&Derivation::from_aterm_bytes(bytes, name).unwrap()),
        }
    }
}

#[derive(Debug, Clone)]
enum Edit {
    Flip(u8),
    Replace(u8),
    Insert(u8),
    Remove,
    Truncate,
    Append(u8),
    Duplicate(usize),
}

fn edit() -> impl Strategy<Value = (Index, Edit)> {
    (
        any::<Index>(),
        prop_oneof![
            (0u8..8).prop_map(Edit::Flip),
            any::<u8>().prop_map(Edit::Replace),
            any::<u8>().prop_map(Edit::Insert),
            Just(Edit::Remove),
            Just(Edit::Truncate),
            any::<u8>().prop_map(Edit::Append),
            (1usize..=64).prop_map(Edit::Duplicate),
        ],
    )
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::WithSource("proptest-regressions"))),
        ..ProptestConfig::default()
    })]

    #[test]
    fn bounded_bytes_are_safe(bytes in vec(any::<u8>(), 0..=4096)) {
        check_bytes(&bytes, "raw");
    }

    #[test]
    fn edited_corpus_inputs_are_safe(seed in 0..SEEDS.len(), edits in vec(edit(), 1..=8)) {
        let (name, seed) = SEEDS[seed];
        let mut bytes = seed.strip_suffix(b"\n").unwrap_or(seed).to_vec();
        for (index, edit) in edits {
            let at = index.index(bytes.len().max(1));
            match edit {
                Edit::Insert(b) => bytes.insert(index.index(bytes.len() + 1), b),
                Edit::Append(b) => bytes.push(b),
                _ if bytes.is_empty() => continue,
                Edit::Flip(bit) => bytes[at] ^= 1 << bit,
                Edit::Replace(b) => bytes[at] = b,
                Edit::Remove => { bytes.remove(at); }
                Edit::Truncate => bytes.truncate(at),
                Edit::Duplicate(len) => bytes.extend_from_within(at..(at + len).min(bytes.len())),
            }
        }
        check_bytes(&bytes, name);
    }

    #[test]
    fn valid_recipes_round_trip(
        store in store(), output in output(), argument in text(), value in json_value(),
        source in any::<[u8; 20]>(), env in text(),
    ) {
        let raw = serde_json::to_vec(&serde_json::json!({"key": &value})).unwrap();
        let attrs = StructuredAttrs::from_json_bytes(raw).unwrap();
        prop_assert_eq!(attrs.get("key"), Some(&value));
        let drv = DerivationBuilder::new_in_store(store.clone(), "example", "system", "/bin/sh")
            .output("out", output)
            .input_source(StorePath::from_parts(source, "source").unwrap())
            .argument(argument).environment("value", env)
            .structured_attrs(attrs).build().unwrap();
        check_derivation(&drv);
        drv.validate().unwrap();
        let expected = store.build_text_path("example.drv", &drv.to_aterm_bytes(), drv.input_sources()).unwrap();
        prop_assert_eq!(drv.drv_path(), expected);
        prop_assert_eq!(drv.clone().into_builder().build().unwrap(), drv);
    }

    #[test]
    fn editing_outputs_matches_a_fresh_build(
        before in btree_set("o[a-z0-9]{0,5}", 1..6),
        after in btree_set("o[a-z0-9]{0,5}", 1..6),
        binary in vec(any::<u8>(), 0..256),
    ) {
        let recipe = || DerivationBuilder::new("pkg", "system", "builder").environment("data", binary.clone());
        let mut edit = recipe();
        for name in before {
            edit = edit.input_addressed_output(name);
        }
        let mut edit = edit.build().unwrap().into_builder();
        edit.outputs_mut().clear();
        let mut fresh = recipe();
        for name in after {
            edit = edit.input_addressed_output(&name);
            fresh = fresh.input_addressed_output(&name);
        }
        let edited = edit.build().unwrap();
        check_derivation(&edited);
        prop_assert_eq!(edited, fresh.build().unwrap());
    }

    #[test]
    fn derived_paths_round_trip(
        store in store(), digest in any::<[u8; 20]>(),
        chain in vec("g[a-z0-9]{0,4}", 0..6), names in vec("o[a-z0-9]{0,4}", 1..6),
    ) {
        let base = StorePath::from_parts(digest, "pkg.drv").unwrap();
        prop_assert_eq!(store.parse_path(store.render_path(&base).as_bytes()).unwrap(), base.clone());
        let mut path = SingleDerivedPath::Opaque(base);
        for name in chain {
            path = SingleDerivedPath::Built { drv_path: Box::new(path), output: name.parse().unwrap() };
        }
        let named = OutputSelection::named(names.iter().chain(names.iter().rev())).unwrap();
        prop_assert_eq!(&named, &OutputSelection::named(names).unwrap());
        for outputs in [OutputSelection::All, named] {
            let derived = DerivedPath::Built { drv_path: path.clone(), outputs };
            prop_assert_eq!(DerivedPath::parse_in(&store, &derived.render(&store)).unwrap(), derived.clone());
            prop_assert_eq!(DerivedPath::parse_legacy_in(&store, &derived.render_legacy(&store)).unwrap(), derived);
        }
    }

    #[test]
    fn dynamic_resolution_matches_concrete_inputs(
        store in store(), digest in any::<[u8; 20]>(), edges in vec("g[a-z0-9]{0,4}", 1..6),
        binary in any::<bool>(),
    ) {
        let base = StorePath::from_parts(digest, "producer.drv").unwrap();
        let realized = StorePath::from_parts(digest, "result").unwrap();
        let mut input = InputDerivation::new(["out"]);
        for name in edges.iter().rev() {
            input = InputDerivation::default().with_dynamic_output(name, input).unwrap();
        }
        let chain = edges.iter().map(String::as_str).chain(["out"]).collect::<Vec<_>>();
        let placeholder = store_path::downstream_placeholder(&base, &chain).unwrap();
        let recipe = |path: &str| {
            let raw = serde_json::to_vec(&serde_json::json!({(path): [path]})).unwrap();
            let mut builder = DerivationBuilder::new_in_store(store.clone(), "pkg", "system", "builder")
                .input_addressed_output("out").argument(format!("{path}{path}"))
                .structured_attrs(StructuredAttrs::from_json_bytes(raw).unwrap());
            if binary {
                builder = builder.environment("binary", [&[0xff][..], path.as_bytes(), &[0xfe]].concat());
            }
            builder
        };
        let drv = recipe(&placeholder).input_derivation(base.clone(), input).build().unwrap();
        check_derivation(&drv);
        let mut calls = Vec::new();
        let resolved = drv.try_resolve_dynamic_inputs(|path| {
            calls.push(path.clone());
            Ok::<_, ()>(realized.clone())
        }).unwrap();
        prop_assert_eq!(calls.len(), 1);
        prop_assert_eq!(calls[0].components(), (&base, chain));
        let expected = recipe(&store.render_path(&realized)).input_source(realized).build().unwrap();
        prop_assert_eq!(resolved, expected);
    }

    #[test]
    fn streaming_and_one_shot_hashes_agree(
        algorithm in algorithm(), bytes in vec(any::<u8>(), 0..2048), size in 1usize..256,
    ) {
        let mut hasher = NixHasher::new(algorithm);
        for chunk in bytes.chunks(size) {
            hasher.update(chunk);
        }
        prop_assert_eq!(hasher.finalize(), hash_bytes(algorithm, &bytes));
        prop_assert_eq!(nixbase32::decode(nixbase32::encode(&bytes).as_bytes()).unwrap(), bytes);
    }
}
