use nix_derivation::{
    Derivation, DerivationBuilder, DynamicInputResolution, Error, InputDerivation,
    InputDerivationHash, StorePath, StructuredAttrs, ValidatedDerivation,
};

fn builder() -> DerivationBuilder {
    DerivationBuilder::new("x", "x86_64-linux", "/bin/sh")
}

#[test]
fn accepted_json_must_have_a_serializable_fixed_output() {
    let bad = include_str!("fixtures/json-v4/fixed-output.json")
        .replace(r#""name": "busybox""#, r#""name": "bad/name""#);
    assert!(matches!(
        Derivation::from_json_bytes(bad.as_bytes()),
        Err(Error::InvalidStorePath(_))
    ));
}

#[test]
fn structured_attribute_keys_round_trip_as_data() {
    let data = br#"{"$serde_json::private::RawValue":1}"#;
    let attrs = StructuredAttrs::from_json_bytes(data).unwrap();
    assert_eq!(attrs.canonical_json(), data);
}

#[test]
fn an_output_cannot_introduce_a_reserved_environment_entry() {
    assert!(builder().input_addressed_output("__json").build().is_err());
}

#[test]
fn systems_that_cannot_round_trip_are_rejected() {
    for system in ["x\"y", "x\\y"] {
        let mut edit = builder().input_addressed_output("out");
        *edit.system_mut() = system.into();
        assert!(edit.build().is_err());
    }
}

#[test]
fn omitted_dynamic_resolution_must_not_erase_inputs() {
    let input = include_str!("fixtures/try-resolve-input.aterm").trim_end();
    let drv =
        ValidatedDerivation::from_aterm_bytes(input.as_bytes(), "try-resolve-consumer").unwrap();
    assert!(
        matches!(drv.resolve_dynamic_inputs(DynamicInputResolution::default()),
        Err(Error::MissingDynamicOutput(path)) if path.components().1 == ["out", "out"])
    );
}

#[test]
fn adding_an_output_to_a_built_recipe_matches_fresh_construction() {
    let original = builder().input_addressed_output("out").build().unwrap();
    let edited = original
        .into_builder()
        .input_addressed_output("dev")
        .build()
        .unwrap();
    let fresh = builder()
        .input_addressed_output("out")
        .input_addressed_output("dev")
        .build()
        .unwrap();
    assert_eq!(edited, fresh);
}

#[test]
fn validating_a_deferred_output_needs_no_unused_resolver() {
    let producer = StorePath::from_parts([0; 20], "dep.drv").unwrap();
    let drv = builder()
        .input_addressed_output("out")
        .input_derivation(producer, InputDerivation::new(["out"]))
        .build_with_input_hashes(|_| InputDerivationHash::Deferred)
        .unwrap();
    drv.validate_with_input_hashes(|_| -> [u8; 32] { panic!("unexpected lookup") })
        .unwrap();
    drv.validate().unwrap();
}

#[test]
fn raw_structured_json_from_a_v4_document_preserves_original_bytes() {
    let attrs = r#"{"z" : 42, "a" : true}"#;
    let wire = format!(
        r#"{{"name":"x","system":"x","builder":"x","env":{{}},"args":[],"inputs":{{"srcs":[],"drvs":{{}}}},"outputs":{{"out":{{}}}},"structuredAttrs":{attrs},"version":4}}"#
    );
    let drv = Derivation::from_json_bytes(wire.as_bytes()).unwrap();
    assert_eq!(drv.structured_attrs().unwrap().raw_json(), attrs.as_bytes());
}

#[test]
fn nested_serde_keys_are_data_in_both_formats() {
    let raw = br#"{"nested":[{"$serde_json::private::RawValue":"true"}]}"#;
    let attrs = StructuredAttrs::from_json_bytes(raw).unwrap();
    let clone = attrs.clone();
    assert!(std::ptr::eq(attrs.raw_json(), clone.raw_json()));
    assert!(std::ptr::eq(attrs.canonical_json(), clone.canonical_json()));
    let drv = builder()
        .input_addressed_output("out")
        .structured_attrs(attrs)
        .build()
        .unwrap();
    let at = ValidatedDerivation::from_aterm_bytes(&drv.to_aterm_bytes(), "x").unwrap();
    let json = Derivation::from_json_bytes(&drv.to_json_bytes().unwrap()).unwrap();
    assert_eq!(at, drv);
    assert_eq!(json, *drv);
    assert_eq!(
        nix_derivation::json::to_value(&json).unwrap()["structuredAttrs"]["nested"][0]["$serde_json::private::RawValue"],
        "true"
    );
}

#[test]
fn streaming_hashers_work_with_io_copy_and_the_writer() {
    use nix_derivation::{HashAlgorithm::*, NixHasher, hash_bytes};
    let drv = builder().input_addressed_output("out").build().unwrap();
    let bytes = drv.to_aterm_bytes();
    for algorithm in [Blake3, Md5, Sha1, Sha256, Sha512] {
        let mut hasher = NixHasher::new(algorithm);
        drv.write_aterm(&mut hasher).unwrap();
        let mut copy = NixHasher::new(algorithm);
        std::io::copy(&mut bytes.as_slice(), &mut copy).unwrap();
        let expected = hash_bytes(algorithm, &bytes);
        assert_eq!(hasher.finalize(), expected);
        assert_eq!(copy.finalize(), expected);
    }
}

#[test]
fn removing_a_deferred_output_clears_its_generated_binding() {
    let input = StorePath::from_parts([0; 20], "dep.drv").unwrap();
    let recipe = builder()
        .input_addressed_output("out")
        .input_derivation(input, InputDerivation::new(["out"]));
    let deferred = recipe
        .clone()
        .input_addressed_output("dev")
        .build_with_input_hashes(|_| InputDerivationHash::Deferred)
        .unwrap();
    let mut edit = deferred.into_builder();
    edit.outputs_mut().remove("dev");
    let edited = edit.build_with_input_hashes(|_| [0; 32]).unwrap();
    assert_eq!(edited, recipe.build_with_input_hashes(|_| [0; 32]).unwrap());
}

#[test]
fn parsed_fields_written_verbatim_must_round_trip() {
    for input in [
        r#"Derive([],[],[],"bad\"system","builder",[],[])"#,
        r#"Derive([("bad\\name","","","")],[],[],"system","builder",[],[])"#,
        r#"Derive([],[("/nix/store/00000000000000000000000000000000-x.drv",["a\"b"])],[],"s","b",[],[])"#,
        r#"DrvWithVersion("xp-dyn-drv",[],[("/nix/store/00000000000000000000000000000000-x.drv",([],[("a\\b",["out"])]))],[],"s","b",[],[])"#,
    ] {
        assert!(
            matches!(
                Derivation::from_aterm_bytes(input.as_bytes(), "x"),
                Err(Error::InvalidDerivation(_))
            ),
            "{input}"
        );
    }
    let mut json =
        nix_derivation::json::to_value(&builder().input_addressed_output("out").build().unwrap())
            .unwrap();
    json["system"] = "bad\"system".into();
    assert!(Derivation::from_json_bytes(&serde_json::to_vec(&json).unwrap()).is_err());
}

#[test]
fn json_output_shape_cannot_be_supplied_by_a_serde_marker() {
    let wire = br#"{"name":"x","system":"x","builder":"x","env":{},"args":[],"inputs":{"srcs":[],"drvs":{}},"outputs":{"out":{"$serde_json::private::RawValue":"{}"}},"version":4}"#;
    assert!(matches!(
        Derivation::from_json_bytes(wire),
        Err(Error::Json(_))
    ));
}

#[test]
fn decimal_numbers_and_literal_serde_keys_stay_distinct() {
    // Also run with --features serde_json/arbitrary_precision to cover feature unification.
    let input = br#"{"$serde_json::private::Number":"7.25","nested":[1.25,{"$serde_json::private::Number":1e-5}]}"#;
    let attrs = StructuredAttrs::from_json_bytes(input).unwrap();
    assert_eq!(attrs.get("$serde_json::private::Number").unwrap(), "7.25");
    assert_eq!(attrs.get("nested").unwrap()[0].as_f64(), Some(1.25));
    assert_eq!(attrs.canonical_json(), br#"{"$serde_json::private::Number":"7.25","nested":[1.25,{"$serde_json::private::Number":1e-05}]}"#);
    assert!(StructuredAttrs::from_json_bytes(br#"{"deep":[1e400]}"#).is_err());
}
