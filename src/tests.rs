use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use crate::{
    CAHash, ContentAddressMethod, Derivation, DerivationModuloHash, Error, HashAlgorithm,
    InputDerivationHash, NixHash, Output, OutputPathHash,
    store_path::{self, StorePath},
    write,
};

#[test]
fn output_hash_vocabulary_has_canonical_display_names() {
    assert_eq!(HashAlgorithm::Blake3.to_string(), "blake3");
    assert_eq!("blake3".parse(), Ok(HashAlgorithm::Blake3));
    assert_eq!(HashAlgorithm::Sha256.to_string(), "sha256");
    assert_eq!("sha256".parse(), Ok(HashAlgorithm::Sha256));
    assert_eq!(ContentAddressMethod::Nar.to_string(), "nar");
    assert_eq!("nar".parse(), Ok(ContentAddressMethod::Nar));
    assert_eq!(ContentAddressMethod::Flat.as_str(), "flat");

    let hash = NixHash::Sha256([0; 32]);
    assert_eq!(hash.algorithm(), HashAlgorithm::Sha256);
    assert_eq!(CAHash::Nar(hash).method(), ContentAddressMethod::Nar);
}

const PATH: &str = "/nix/store/00000000000000000000000000000000-example";

fn aterm(output: &str, environment: &str) -> Vec<u8> {
    format!("Derive([{output}],[],[],\"x86_64-linux\",\"/bin/sh\",[\"-c\"],[{environment}])")
        .into_bytes()
}

#[test]
fn parses_and_round_trips_every_modern_output_variant() {
    let fixed_ca = CAHash::Nar(NixHash::Sha256([0; 32]));
    let fixed_path = store_path::build_ca_path(
        "example",
        &fixed_ca,
        std::iter::empty::<&StorePath>(),
        false,
    )
    .unwrap()
    .to_absolute_path();
    let cases = [
        (
            format!("(\"out\",\"{PATH}\",\"\",\"\")"),
            Output::InputAddressed {
                path: StorePath::from_absolute_path(PATH.as_bytes()).unwrap(),
            },
        ),
        (
            "(\"out\",\"\",\"r:sha256\",\"\")".to_owned(),
            Output::Floating {
                method: ContentAddressMethod::Nar,
                hash_algorithm: HashAlgorithm::Sha256,
            },
        ),
        ("(\"out\",\"\",\"\",\"\")".to_owned(), Output::Deferred),
        (
            "(\"out\",\"\",\"text:sha256\",\"impure\")".to_owned(),
            Output::Impure {
                method: ContentAddressMethod::Text,
                hash_algorithm: HashAlgorithm::Sha256,
            },
        ),
        (
            format!(
                "(\"out\",\"{fixed_path}\",\"r:sha256\",\"{}\")",
                "00".repeat(32)
            ),
            Output::Fixed { ca: fixed_ca },
        ),
    ];

    for (encoded_output, expected) in cases {
        let bytes = aterm(&encoded_output, "");
        let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
        assert_eq!(derivation.outputs()["out"], expected);
        assert_eq!(derivation.to_aterm_bytes(), bytes);
    }
}

#[test]
fn fixed_output_checks_the_generated_name_and_recomputes_the_path() {
    let bytes = aterm(
        &format!(r#"("dev","{PATH}","sha512","{}")"#, "aB".repeat(64)),
        "",
    );
    let drv = Derivation::from_aterm_bytes(&bytes, "renamed").unwrap();
    let ca = CAHash::Flat(NixHash::Sha512(Box::new([0xab; 64])));
    let path = store_path::build_ca_path("renamed-dev", &ca, [], false).unwrap();
    assert_eq!(
        drv.to_aterm_bytes(),
        aterm(
            &format!(r#"("dev","{path}","sha512","{}")"#, "ab".repeat(64)),
            ""
        )
    );

    // The suffix can make an otherwise valid derivation name too long.
    let long = "x".repeat(store_path::MAX_NAME_LEN);
    assert!(matches!(
        Derivation::from_aterm_bytes(&bytes, &long),
        Err(Error::InvalidStorePath(store_path::Error::InvalidName(_)))
    ));
}

#[test]
fn fixed_output_still_validates_the_discarded_path() {
    for path in [
        "/other/store/00000000000000000000000000000000-x",
        "/nix/store/0000000000000000000000000000000e-x",
        "/nix/store/00000000000000000000000000000000-bad/name",
    ] {
        let bytes = aterm(
            &format!(r#"("out","{path}","sha256","{}")"#, "00".repeat(32)),
            "",
        );
        assert!(matches!(
            Derivation::from_aterm_bytes(&bytes, "ok"),
            Err(Error::InvalidStorePath(_))
        ));
    }
}

#[test]
fn fixed_output_distinguishes_malformed_hex_from_wrong_digest_length() {
    let parse = |hex: &str| {
        let bytes = aterm(&format!(r#"("out","{PATH}","r:sha256","{hex}")"#), "");
        Derivation::from_aterm_bytes(&bytes, "example")
    };
    for len in [1, 31, 33, 65] {
        assert!(matches!(
            parse(&"ab".repeat(len)),
            Err(Error::InvalidHash(crate::hash::Error::WrongLength {
                algo: HashAlgorithm::Sha256, expected: 32, got,
            })) if got == len
        ));
    }
    for hex in ["f", "gg", &"xx".repeat(32), &"xx".repeat(65)] {
        assert!(matches!(parse(hex), Err(Error::Parse { .. })));
    }
}

#[test]
fn fixed_output_rejects_an_invalid_method_and_algorithm_pair_during_parsing() {
    let bytes = aterm(
        &format!(r#"("out","{PATH}","git:md5","{}")"#, "ab".repeat(16)),
        "",
    );
    assert!(matches!(
        Derivation::from_aterm_bytes(&bytes, "example"),
        Err(Error::InvalidHash(
            crate::hash::Error::InvalidGitHashAlgorithm(HashAlgorithm::Md5)
        ))
    ));
}

#[test]
fn fixed_git_outputs_round_trip_and_hash() {
    let ca = CAHash::Git(NixHash::Sha1([0; 20]));
    let path = store_path::build_ca_path("git-fixed", &ca, std::iter::empty::<&StorePath>(), false)
        .unwrap()
        .to_absolute_path();
    assert_eq!(
        path,
        "/nix/store/9jpyi4pgclb53mq0wd8p36anb1xda4s3-git-fixed"
    );
    let bytes = aterm(
        &format!("(\"out\",\"{path}\",\"git:sha1\",\"{}\")", "00".repeat(20)),
        "",
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "git-fixed").unwrap();
    assert_eq!(derivation.outputs()["out"], Output::Fixed { ca });
    assert_eq!(derivation.to_aterm_bytes(), bytes);
    assert!(derivation.is_fixed_output().unwrap());
    assert_eq!(
        derivation
            .hash_input_derivation_modulo(|_| -> [u8; 32] { unreachable!() })
            .unwrap(),
        InputDerivationHash::fixed_output([
            132, 204, 128, 229, 240, 164, 219, 206, 53, 1, 70, 167, 89, 75, 229, 226, 115, 21, 230,
            102, 250, 15, 32, 16, 104, 151, 253, 113, 62, 183, 11, 85,
        ])
    );
}

#[test]
fn environment_values_are_arbitrary_bytes() {
    let mut bytes = aterm(&format!("(\"out\",\"{PATH}\",\"\",\"\")"), "");
    let insertion = bytes.len() - 2;
    bytes.splice(insertion..insertion, b"(\"raw\",\"\xff\")".iter().copied());

    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    assert_eq!(derivation.environment().get("raw").unwrap(), &vec![0xff]);
    assert_eq!(derivation.to_aterm_bytes(), bytes);
}

#[test]
fn every_byte_value_survives_canonical_escaping() {
    let mut derivation = Derivation::from_aterm_bytes(
        &aterm(&format!("(\"out\",\"{PATH}\",\"\",\"\")"), ""),
        "example",
    )
    .unwrap();
    let all_bytes: Vec<u8> = (0..=u8::MAX).collect();
    derivation
        .environment
        .insert("all-bytes".to_owned(), all_bytes.clone());

    let encoded = derivation.to_aterm_bytes();
    let reparsed = Derivation::from_aterm_bytes(&encoded, "example").unwrap();
    assert_eq!(reparsed.environment["all-bytes"], all_bytes);
    assert_eq!(reparsed.to_aterm_bytes(), encoded);
}

#[test]
fn writer_matches_nix_field_specific_escape_policy() {
    let input = "/nix/store/00000000000000000000000000000000-input.drv";
    let bytes = format!(
        "Derive([(\"out\",\"{PATH}\",\"\",\"\")],[(\"{input}\",[\"out\"])],[],\"system\",\"builder\",[\"argument\"],[])"
    );
    let mut derivation = Derivation::from_aterm_bytes(bytes.as_bytes(), "example").unwrap();
    let output = derivation.outputs.remove("out").unwrap();
    derivation
        .outputs
        .insert("quote\"output".to_owned(), output);
    derivation
        .input_derivations
        .values_mut()
        .next()
        .unwrap()
        .outputs = BTreeSet::from(["slash\\output".to_owned()]);
    derivation.system = "sys\ntem".to_owned();
    derivation.builder = "builder\"\\path\nnext".to_owned();
    derivation.arguments = vec!["tab\targument".to_owned()];

    let encoded = derivation.to_aterm_bytes();
    let expected = format!(
        "Derive([(\"quote\"output\",\"{PATH}\",\"\",\"\")],[(\"{input}\",[\"slash\\output\"])],[],\"sys\ntem\",\"builder\\\"\\\\path\\nnext\",[\"tab\\targument\"],[])"
    );
    assert_eq!(encoded, expected.as_bytes());
}

#[test]
fn masked_serialization_clears_output_path_and_environment_value() {
    let bytes = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        &format!("(\"out\",\"{PATH}\"),(\"z\",\"kept\")"),
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    let mut masked = Vec::new();
    write::serialize_output_modulo(&derivation, &mut masked, &BTreeMap::new()).unwrap();
    assert_eq!(
        masked,
        aterm(
            "(\"out\",\"\",\"\",\"\")",
            "(\"out\",\"\"),(\"z\",\"kept\")"
        )
    );
}

#[test]
fn modulo_writer_serializes_requested_output_names() {
    let input_a = "/nix/store/00000000000000000000000000000000-a.drv";
    let input_b = "/nix/store/00000000000000000000000000000000-b.drv";
    let bytes = format!(
        "Derive([(\"out\",\"{PATH}\",\"\",\"\")],[(\"{input_a}\",[\"dev\"]),(\"{input_b}\",[\"out\"])],[],\"x86_64-linux\",\"/bin/sh\",[],[])"
    );
    let derivation = Derivation::from_aterm_bytes(bytes.as_bytes(), "example").unwrap();
    let hash = [0x12; 32];
    let names = BTreeSet::from(["dev".to_owned(), "out".to_owned()]);
    let actual = BTreeMap::from([(DerivationModuloHash::new(hash), &names)]);
    let mut serialized = Vec::new();
    write::serialize_input_modulo(&derivation, &mut serialized, &actual).unwrap();
    assert!(
        String::from_utf8(serialized)
            .unwrap()
            .contains(&format!("(\"{}\",[\"dev\",\"out\"])", "12".repeat(32)))
    );
}

#[test]
fn dynamic_inputs_defer_modulo_hashing_until_resolution() {
    let input_path = "/nix/store/00000000000000000000000000000000-input.drv";
    let bytes = format!(
        "DrvWithVersion(\"xp-dyn-drv\",[(\"out\",\"{PATH}\",\"\",\"\")],[(\"{input_path}\",([],[(\"generated\",[\"out\"])]))],[],\"x86_64-linux\",\"/bin/sh\",[],[(\"out\",\"{PATH}\")])"
    );
    let derivation = Derivation::from_aterm_bytes(bytes.as_bytes(), "example").unwrap();
    let calls = Cell::new(0);
    let actual = derivation
        .hash_output_path_modulo(|_| {
            calls.set(calls.get() + 1);
            [0x42; 32]
        })
        .unwrap();
    assert_eq!(calls.get(), 0);
    assert_eq!(actual, OutputPathHash::Deferred);
    assert_eq!(
        derivation
            .hash_input_derivation_modulo(|_| [0x42; 32])
            .unwrap(),
        InputDerivationHash::Deferred
    );
}

#[test]
fn fallible_hash_resolver_reports_the_input_path() {
    let input = "/nix/store/00000000000000000000000000000000-input.drv";
    let bytes = format!(
        "Derive([(\"out\",\"{PATH}\",\"\",\"\")],[(\"{input}\",[\"out\"])],[],\"x86_64-linux\",\"/bin/sh\",[],[])"
    );
    let derivation = Derivation::from_aterm_bytes(bytes.as_bytes(), "example").unwrap();

    let error = derivation
        .try_hash_output_path_modulo(|_| Err::<[u8; 32], _>("not found"))
        .unwrap_err();
    assert_eq!(
        error,
        crate::InputResolutionError::Resolve {
            path: StorePath::from_absolute_path(input.as_bytes()).unwrap(),
            error: "not found",
        }
    );
}

#[test]
fn structured_attrs_match_nix_shell_shape() {
    let placeholder = store_path::hash_placeholder("out");
    let json = format!(
        r#"{{"array":[1,true,null],"assoc":{{"b":false,"x":"y"}},"bad key":"ignored","message":"it's","token":"prefix-{placeholder}-suffix"}}"#
    );
    let escaped_json = json.replace('"', "\\\"");
    let bytes = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        &format!("(\"__json\",\"{escaped_json}\")"),
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    assert!(!derivation.environment().contains_key("__json"));
    let files = derivation.structured_attrs_files().unwrap().unwrap();
    assert_eq!(
        files.json,
        format!(
            r#"{{"array":[1,true,null],"assoc":{{"b":false,"x":"y"}},"bad key":"ignored","message":"it's","outputs":{{"out":"{PATH}"}},"token":"prefix-{PATH}-suffix"}}"#
        )
        .as_bytes()
    );
    assert_eq!(
        files.shell,
        format!(
            "declare -a array=(1 1 '' )\ndeclare -A assoc=(['b']= ['x']='y' )\ndeclare message='it'\\''s'\ndeclare -A outputs=(['out']='{PATH}' )\ndeclare token='prefix-{PATH}-suffix'\n"
        )
        .as_bytes()
    );

    let scratch: StorePath = "/nix/store/11111111111111111111111111111111-example-scratch"
        .parse()
        .unwrap();
    let scratch_files = derivation
        .structured_attrs_files_with_output_paths(&BTreeMap::from([(
            "out".to_owned(),
            scratch.clone(),
        )]))
        .unwrap()
        .unwrap();
    assert!(
        scratch_files
            .json
            .windows(scratch.to_absolute_path().len())
            .any(|window| window == scratch.to_absolute_path().as_bytes())
    );
    assert!(
        !scratch_files
            .json
            .windows(store_path::hash_placeholder("out").len())
            .any(|window| window == store_path::hash_placeholder("out").as_bytes())
    );
}

// exportReferencesGraph needs store metadata, so the plain file generators
// refuse it. With the closures supplied for exactly the keys it names, each
// closure is written into .attrs.json under its key, as Nix writes it, and
// .attrs.sh leaves the non-scalar values out.
#[test]
fn structured_attrs_files_take_supplied_reference_graphs() {
    let dep = "/nix/store/22222222222222222222222222222222-dep";
    let json = format!(r#"{{"exportReferencesGraph":{{"closure":["{dep}"]}},"outputs":["out"]}}"#);
    let escaped_json = json.replace('"', "\\\"");
    let bytes = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        &format!("(\"__json\",\"{escaped_json}\")"),
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    assert!(derivation.structured_attrs_files().is_err());

    let closure = serde_json::json!([{
        "path": dep,
        "narSize": 8,
        "narHash": "sha256:1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s",
        "references": [],
        "valid": true,
        "closureSize": 8,
    }]);
    let graphs = BTreeMap::from([("closure".to_owned(), closure)]);
    let files = derivation
        .structured_attrs_files_with_reference_graphs(&graphs)
        .unwrap()
        .unwrap();
    assert_eq!(
        files.json,
        format!(
            r#"{{"closure":[{{"closureSize":8,"narHash":"sha256:1b8m03r63zqhnjf7l5wnldhh7c134ap5vpj0850ymkq1iyzicy5s","narSize":8,"path":"{dep}","references":[],"valid":true}}],"exportReferencesGraph":{{"closure":["{dep}"]}},"outputs":{{"out":"{PATH}"}}}}"#
        )
        .as_bytes()
    );
    assert_eq!(
        files.shell,
        format!("declare -A outputs=(['out']='{PATH}' )\n").as_bytes()
    );

    // A graph for a key exportReferencesGraph does not name, or a missing
    // one, is an error.
    let extra = BTreeMap::from([
        ("closure".to_owned(), serde_json::json!([])),
        ("other".to_owned(), serde_json::json!([])),
    ]);
    assert!(
        derivation
            .structured_attrs_files_with_reference_graphs(&extra)
            .is_err()
    );
    assert!(
        derivation
            .structured_attrs_files_with_reference_graphs(&BTreeMap::new())
            .is_err()
    );
}

// Nix ignores an exportReferencesGraph that is not an object, with a
// warning, so the files are generated without any graph.
#[test]
fn structured_attrs_files_ignore_a_non_object_reference_graph() {
    let json = r#"{"exportReferencesGraph":["closure"],"outputs":["out"]}"#;
    let escaped_json = json.replace('"', "\\\"");
    let bytes = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        &format!("(\"__json\",\"{escaped_json}\")"),
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    let files = derivation.structured_attrs_files().unwrap().unwrap();
    assert_eq!(
        files.json,
        format!(r#"{{"exportReferencesGraph":["closure"],"outputs":{{"out":"{PATH}"}}}}"#)
            .as_bytes()
    );
}

#[test]
fn structured_attrs_files_merge_outputs_and_rewrite_borrowed_values() {
    let out_placeholder = store_path::hash_placeholder("out");
    let dev_placeholder = store_path::hash_placeholder("dev");
    let attrs = crate::StructuredAttrs::from_json_bytes(
        format!(
            r#"{{"after":"{dev_placeholder}-{out_placeholder}","before":"plain","nested":{{"{out_placeholder}":"{dev_placeholder}"}},"outputs":{{"stale":"ignored"}}}}"#
        )
        .into_bytes(),
    )
    .unwrap();
    let dev = "/nix/store/11111111111111111111111111111111-example-dev";
    let out = "/nix/store/22222222222222222222222222222222-example";
    let output_paths = BTreeMap::from([
        ("dev".to_owned(), dev.parse().unwrap()),
        ("out".to_owned(), out.parse().unwrap()),
    ]);

    let files = crate::structured_attrs::files(
        &attrs,
        &crate::StoreDir::default(),
        &output_paths,
        &BTreeMap::new(),
    )
    .unwrap();

    assert_eq!(
        files.json,
        format!(
            r#"{{"after":"{dev}-{out}","before":"plain","nested":{{"{out}":"{dev}"}},"outputs":{{"dev":"{dev}","out":"{out}"}}}}"#
        )
        .as_bytes()
    );
    assert_eq!(
        files.shell,
        format!(
            "declare after='{dev}-{out}'\ndeclare before='plain'\ndeclare -A nested=(['{out}']='{dev}' )\ndeclare -A outputs=(['dev']='{dev}' ['out']='{out}' )\n"
        )
        .as_bytes()
    );
    assert_eq!(attrs.get("outputs").unwrap()["stale"], "ignored");
    assert_eq!(
        attrs.get("nested").unwrap()[&out_placeholder],
        dev_placeholder
    );
}

#[test]
fn structured_attrs_files_rewrite_many_repeated_placeholders() {
    const REPETITIONS: usize = 50_000;

    let out_placeholder = store_path::hash_placeholder("out");
    let attrs = crate::StructuredAttrs::from_json_bytes(
        format!(r#"{{"message":"{}"}}"#, out_placeholder.repeat(REPETITIONS)).into_bytes(),
    )
    .unwrap();
    let dev = "/nix/store/11111111111111111111111111111111-example-dev";
    let out = "/nix/store/22222222222222222222222222222222-example";
    let output_paths = BTreeMap::from([
        ("dev".to_owned(), dev.parse().unwrap()),
        ("out".to_owned(), out.parse().unwrap()),
    ]);

    let files = crate::structured_attrs::files(
        &attrs,
        &crate::StoreDir::default(),
        &output_paths,
        &BTreeMap::new(),
    )
    .unwrap();
    let expected_message = out.repeat(REPETITIONS);

    assert_eq!(
        files.json,
        format!(r#"{{"message":"{expected_message}","outputs":{{"dev":"{dev}","out":"{out}"}}}}"#)
            .as_bytes()
    );
    assert_eq!(
        files.shell,
        format!(
            "declare message='{expected_message}'\ndeclare -A outputs=(['dev']='{dev}' ['out']='{out}' )\n"
        )
        .as_bytes()
    );
}

#[test]
fn invalid_structured_attrs_are_rejected_during_parsing() {
    for encoded in ["not-json", "[]", r#"{"x":1e400}"#, r#"{"x":1} null"#] {
        let escaped = encoded.replace('"', "\\\"");
        let bytes = aterm(
            &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
            &format!("(\"__json\",\"{escaped}\")"),
        );
        assert!(matches!(
            Derivation::from_aterm_bytes(&bytes, "example"),
            Err(Error::StructuredAttrs(_))
        ));
    }
}

#[test]
fn structured_float_formatting_matches_nix_json_dump() {
    let nix_json = r#"{"five":1e-05,"fixed":0.0001,"large":1e+20,"negativeZero":-0.0,"seven":1e-07,"whole":10000000.0}"#;
    let attrs = crate::StructuredAttrs::from_json_bytes(
        br#"{"fixed":0.0001,"large":1e20,"negativeZero":-0.0,"seven":1e-7,"five":1e-5,"whole":1e7}"#,
    )
    .unwrap();
    assert_eq!(attrs.canonical_json(), nix_json.as_bytes());

    let bytes = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        &format!("(\"__json\",\"{}\")", nix_json.replace('"', "\\\"")),
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    assert_eq!(derivation.to_aterm_bytes(), bytes);
}

#[test]
fn rejects_trailing_bytes_and_unknown_or_misplaced_dynamic_syntax() {
    let mut trailing = aterm(&format!("(\"out\",\"{PATH}\",\"\",\"\")"), "");
    trailing.push(b'\n');
    assert!(matches!(
        Derivation::from_aterm_bytes(&trailing, "example"),
        Err(Error::Parse { .. })
    ));
    assert!(matches!(
        Derivation::from_aterm_bytes(
            b"DrvWithVersion(\"future\",[],[],[],\"x\",\"b\",[],[])",
            "x"
        ),
        Err(Error::Parse { .. })
    ));
    let input = "/nix/store/00000000000000000000000000000000-input.drv";
    let traditional_with_dynamic_node =
        format!("Derive([],[(\"{input}\",([\"out\"],[]))],[],\"x\",\"b\",[],[])");
    assert!(matches!(
        Derivation::from_aterm_bytes(traditional_with_dynamic_node.as_bytes(), "x"),
        Err(Error::Parse { .. })
    ));
}

#[test]
fn recursive_dynamic_inputs_match_nix_234_aterm_grammar() {
    let input = "/nix/store/00000000000000000000000000000000-dep2.drv";
    let bytes = format!(
        "DrvWithVersion(\"xp-dyn-drv\",[],[(\"{input}\",([\"cat\",\"dog\"],[(\"cat\",[\"kitten\"]),(\"goose\",([\"gosling\"],[(\"egg\",[\"out\"])]))]))],[],\"wasm-sel4\",\"foo\",[\"bar\",\"baz\"],[(\"BIG_BAD\",\"WOLF\")])"
    );
    let derivation = Derivation::from_aterm_bytes(bytes.as_bytes(), "dyn").unwrap();
    assert_eq!(derivation.to_aterm_bytes(), bytes.as_bytes());

    let node =
        &derivation.input_derivations()[&StorePath::from_absolute_path(input.as_bytes()).unwrap()];
    assert_eq!(
        node.outputs(),
        &BTreeSet::from(["cat".to_owned(), "dog".to_owned()])
    );
    assert!(
        node.dynamic_outputs()["goose"]
            .dynamic_outputs()
            .contains_key("egg")
    );
    assert_eq!(node.max_depth(), 2);
    assert_eq!(node.walk().count(), 4);
    assert!(matches!(
        derivation.validate(),
        Err(Error::InvalidDerivation(_))
    ));
}

#[test]
fn versioned_form_is_downgraded_when_no_dynamic_node_is_needed() {
    let input = "/nix/store/00000000000000000000000000000000-input.drv";
    let versioned =
        format!("DrvWithVersion(\"xp-dyn-drv\",[],[(\"{input}\",[\"out\"])],[],\"x\",\"b\",[],[])");
    let canonical = versioned.replacen("DrvWithVersion(\"xp-dyn-drv\",", "Derive(", 1);
    let derivation = Derivation::from_aterm_bytes(versioned.as_bytes(), "x").unwrap();
    assert_eq!(derivation.to_aterm_bytes(), canonical.as_bytes());
}

#[test]
fn excessive_dynamic_nesting_is_rejected_without_overflowing_the_stack() {
    let input = "/nix/store/00000000000000000000000000000000-input.drv";
    let mut node = "[\"out\"]".to_owned();
    for _ in 0..300 {
        node = format!("([\"out\"],[(\"next\",{node})])");
    }
    let bytes =
        format!("DrvWithVersion(\"xp-dyn-drv\",[],[(\"{input}\",{node})],[],\"x\",\"b\",[],[])");
    assert!(matches!(
        Derivation::from_aterm_bytes(bytes.as_bytes(), "deep"),
        Err(Error::Parse { .. })
    ));
}

#[test]
fn deepest_supported_dynamic_input_round_trips_and_walks() {
    let input = "/nix/store/00000000000000000000000000000000-input.drv";
    let mut node = "[\"out\"]".to_owned();
    for level in 0..256 {
        node = format!("([\"out\"],[(\"level-{level:03}\",{node})])");
    }
    let bytes = format!(
        "DrvWithVersion(\"xp-dyn-drv\",[(\"out\",\"\",\"r:sha256\",\"\")],[(\"{input}\",{node})],[],\"x86_64-linux\",\"/bin/sh\",[],[])"
    );

    let derivation = Derivation::from_aterm_bytes(bytes.as_bytes(), "deep").unwrap();
    derivation.validate().unwrap();
    assert_eq!(derivation.to_aterm_bytes(), bytes.as_bytes());

    let input = derivation.input_derivations().values().next().unwrap();
    assert_eq!(input.max_depth(), 256);
    assert_eq!(input.walk().count(), 257);
    let deepest = input.walk().last().unwrap();
    assert_eq!(deepest.depth(), 256);
    assert_eq!(deepest.dynamic_output(), Some("level-000"));
    assert_eq!(
        deepest.input().outputs(),
        &BTreeSet::from(["out".to_owned()])
    );
}

#[test]
fn parser_matches_nix_duplicate_insertion_semantics() {
    let path_a = PATH;
    let path_b = "/nix/store/11111111111111111111111111111111-second";
    let input = "/nix/store/00000000000000000000000000000000-input.drv";
    let bytes = format!(
        "Derive([(\"out\",\"{path_a}\",\"\",\"\"),(\"out\",\"{path_b}\",\"\",\"\")],[(\"{input}\",[\"dev\"]),(\"{input}\",[\"out\",\"out\"])],[\"{path_a}\",\"{path_a}\"],\"x\",\"b\",[],[(\"k\",\"first\"),(\"k\",\"last\")])"
    );
    let derivation = Derivation::from_aterm_bytes(bytes.as_bytes(), "x").unwrap();
    assert_eq!(
        derivation.outputs()["out"],
        Output::InputAddressed {
            path: StorePath::from_absolute_path(path_a.as_bytes()).unwrap()
        }
    );
    assert_eq!(
        derivation.input_derivations()[&StorePath::from_absolute_path(input.as_bytes()).unwrap()]
            .outputs(),
        &BTreeSet::from(["out".to_owned()])
    );
    assert_eq!(derivation.environment["k"], b"last");
    assert_eq!(derivation.input_sources.len(), 1);
}

#[test]
fn only_the_last_structured_attributes_binding_is_parsed() {
    let bytes = aterm(
        r#"("out","","","")"#,
        r#"("__json","invalid"),("x","y"),("__json","{}")"#,
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    assert_eq!(derivation.structured_attrs().unwrap().raw_json(), b"{}");
    assert!(!derivation.environment().contains_key("__json"));
    assert_eq!(derivation.environment()["x"], b"y");
}

#[test]
fn structured_attrs_are_canonicalized_like_nix_json_dump() {
    let json = r#" { "z" : 1, "a" : { "y" : true, "b" : null } } "#;
    let bytes = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        &format!("(\"__json\",\"{}\")", json.replace('"', "\\\"")),
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    let encoded = String::from_utf8(derivation.to_aterm_bytes()).unwrap();
    assert!(encoded.contains(r#"("__json","{\"a\":{\"b\":null,\"y\":true},\"z\":1}")"#));
}

#[test]
fn structured_attrs_remain_sorted_between_environment_entries() {
    let bytes = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        r#"("z","last"),("__json","{\"b\":1,\"a\":2}"),("A","first")"#,
    );
    let derivation = Derivation::from_aterm_bytes(&bytes, "example").unwrap();
    let cloned_before_canonicalization = derivation.clone();
    let encoded = String::from_utf8(derivation.to_aterm_bytes()).unwrap();
    let first = encoded.find(r#"("A","first")"#).unwrap();
    let structured = encoded.find(r#"("__json","{\"a\":2,\"b\":1}")"#).unwrap();
    let last = encoded.find(r#"("z","last")"#).unwrap();
    assert!(first < structured && structured < last);
    assert_eq!(derivation, cloned_before_canonicalization);
}

#[test]
fn validation_rejects_invalid_output_type_combinations() {
    let cases = [
        "Derive([],[],[],\"x\",\"b\",[],[])".to_owned(),
        format!(
            "Derive([(\"a\",\"{PATH}\",\"\",\"\"),(\"b\",\"\",\"\",\"\")],[],[],\"x\",\"b\",[],[])"
        ),
        "Derive([(\"a\",\"\",\"sha1\",\"\"),(\"b\",\"\",\"sha256\",\"\")],[],[],\"x\",\"b\",[],[])"
            .to_owned(),
    ];
    for bytes in cases {
        let derivation = Derivation::from_aterm_bytes(bytes.as_bytes(), "invalid").unwrap();
        assert!(matches!(
            derivation.validate(),
            Err(Error::InvalidDerivation(_) | Error::MixedOutputTypes { .. })
        ));
        assert!(
            derivation
                .hash_input_derivation_modulo(|_| [0; 32])
                .is_err()
        );
    }
}

#[test]
fn validation_checks_nix_derived_output_paths_and_environment() {
    const EXPECTED: &str = "/nix/store/akkdxfxcn3zapi7a93n60nxk499zylgv-example";
    let valid = aterm(
        &format!("(\"out\",\"{EXPECTED}\",\"\",\"\")"),
        &format!("(\"out\",\"{EXPECTED}\")"),
    );
    Derivation::from_aterm_bytes(&valid, "example")
        .unwrap()
        .validate()
        .unwrap();

    let wrong_path = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        &format!("(\"out\",\"{PATH}\")"),
    );
    assert!(matches!(
        Derivation::from_aterm_bytes(&wrong_path, "example")
            .unwrap()
            .validate(),
        Err(Error::OutputPathMismatch { .. })
    ));

    let missing_environment = aterm(&format!("(\"out\",\"{EXPECTED}\",\"\",\"\")"), "");
    assert!(matches!(
        Derivation::from_aterm_bytes(&missing_environment, "example")
            .unwrap()
            .validate(),
        Err(Error::MissingOutputEnvironment(name)) if name == "out"
    ));

    let input_path = "/nix/store/00000000000000000000000000000000-input.drv";
    let draft = format!(
        "Derive([(\"out\",\"{PATH}\",\"\",\"\")],[(\"{input_path}\",[\"out\"])],[],\"x86_64-linux\",\"/bin/sh\",[\"-c\"],[(\"out\",\"{PATH}\")])"
    );
    let draft = Derivation::from_aterm_bytes(draft.as_bytes(), "with-input").unwrap();
    let input_hash = [0x42; 32];
    let modulo = draft
        .hash_output_path_modulo(|_| input_hash)
        .unwrap()
        .into_ready()
        .unwrap();
    let expected = store_path::build_output_path(modulo, "out", "with-input").unwrap();
    let expected = expected.to_absolute_path();
    let valid_with_input = format!(
        "Derive([(\"out\",\"{expected}\",\"\",\"\")],[(\"{input_path}\",[\"out\"])],[],\"x86_64-linux\",\"/bin/sh\",[\"-c\"],[(\"out\",\"{expected}\")])"
    );
    let valid_with_input =
        Derivation::from_aterm_bytes(valid_with_input.as_bytes(), "with-input").unwrap();
    assert!(valid_with_input.validate().is_err());
    valid_with_input
        .validate_with_input_hashes(|_| input_hash)
        .unwrap();
}

#[test]
fn every_truncated_prefix_is_rejected_without_panicking() {
    let bytes = aterm(
        &format!("(\"out\",\"{PATH}\",\"\",\"\")"),
        "(\"escaped\",\"quote: \\\" slash: \\\\ newline: \\n\")",
    );
    for end in 0..bytes.len() {
        assert!(
            Derivation::from_aterm_bytes(&bytes[..end], "example").is_err(),
            "prefix of length {end} unexpectedly parsed"
        );
    }
    Derivation::from_aterm_bytes(&bytes, "example").unwrap();
}

#[test]
fn arbitrary_bounded_inputs_never_panic() {
    let mut state = 0x78d4_2f9a_13c6_b5e1_u64;
    for case in 0..10_000 {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1);
        let len = (state as usize) % 1_024;
        let mut bytes = vec![0; len];
        for byte in &mut bytes {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *byte = (state >> 32) as u8;
        }
        let _ = Derivation::from_aterm_bytes(&bytes, &format!("fuzz-{case}"));
    }
}
