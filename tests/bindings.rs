use std::collections::BTreeMap;

use nix_derivation::{
    Argument, CAHash, ContentAddressMethod, DerivationBuilder, Error, HashAlgorithm,
    OutputRewrites, OutputSpec, StoreDir, StorePath, StructuredAttrs, nixbase32, store_path,
};

#[test]
fn arguments_and_binary_bindings_share_scratch_paths() {
    let store = StoreDir::new("/alt/store").unwrap();
    let out = StorePath::from_parts([0; 20], "pkg").unwrap();
    let dev = StorePath::from_parts([1; 20], "pkg-dev").unwrap();
    let paths = BTreeMap::from([("out".into(), out.clone()), ("dev".into(), dev.clone())]);
    let rewrites = OutputRewrites::new(&store, &paths).unwrap();
    let a = store_path::hash_placeholder("out");
    let b = store_path::hash_placeholder("dev");
    let unknown = store_path::hash_placeholder("unknown");
    let input = format!("{a}{b}/{unknown}/{a}");
    let expected = format!(
        "{}{}/{unknown}/{}",
        store.render_path(&out),
        store.render_path(&dev),
        store.render_path(&out),
    );
    assert_eq!(rewrites.argument(input.clone()), expected);

    let env = BTreeMap::from([
        ("passAsFile".into(), b"payload\tmissing\r\npayload".to_vec()),
        (
            "payload".into(),
            [&[255][..], input.as_bytes(), &[0]].concat(),
        ),
        ("plain".into(), input.into_bytes()),
    ]);
    let bindings = rewrites.bindings(env).collect::<Vec<_>>();
    assert_eq!(bindings.len(), 3);
    assert_eq!(bindings[0].variable, "passAsFile");
    assert_eq!(bindings[1].variable, "payloadPath");
    assert_eq!(
        bindings[1].file.as_deref(),
        Some(".attr-1r9mm7am5f7ra9ll59s8wxz6s2q33c6asmfg8xqwfdz7apnmk7r3")
    );
    assert_eq!(
        bindings[1].value,
        [&[255][..], expected.as_bytes(), &[0]].concat()
    );
    assert_eq!(bindings[2].variable, "plain");
    assert_eq!(bindings[2].file, None);
    assert_eq!(bindings[2].value, expected.as_bytes());
}

#[test]
fn variable_names_expand_after_pass_as_file_selection_and_hashing() {
    let out = StorePath::from_parts([1; 20], "keys").unwrap();
    let paths = BTreeMap::from([("out".into(), out.clone())]);
    let rewrites = OutputRewrites::new(&StoreDir::default(), &paths).unwrap();
    let placeholder = store_path::hash_placeholder("out");
    let env = BTreeMap::from([
        (format!("FILE{placeholder}"), b"hello".to_vec()),
        (format!("KEY{placeholder}"), b"example".to_vec()),
        (
            "passAsFile".into(),
            format!("FILE{placeholder}").into_bytes(),
        ),
    ]);
    let entries = rewrites.bindings(env).collect::<Vec<_>>();
    // Nix 2.35.6 hashes the literal FILE<placeholder> key.
    assert_eq!(entries[0].variable, format!("FILE{out}Path"));
    assert_eq!(
        entries[0].file.as_deref(),
        Some(".attr-1ajwdasr100y5rsf24764hsgs5rkn1r861rbi45r72nkhcz5hkzv")
    );
    assert_eq!(entries[1].variable, format!("KEY{out}"));
    assert_eq!(entries[2].value, format!("FILE{out}").as_bytes());
}

#[test]
fn redirected_outputs_agree_in_arguments_bindings_and_files() {
    let store = StoreDir::new("/alt/store").unwrap();
    let drv = DerivationBuilder::new_in_store(store.clone(), "pkg", "system", "/builder")
        .input_addressed_output("out")
        .input_addressed_output("dev")
        .argument(Argument::output("out"))
        .build()
        .unwrap();
    let original = drv.resolved_output("out").unwrap().path.unwrap();
    let dev = drv
        .resolved_output("dev")
        .unwrap()
        .path
        .unwrap()
        .into_owned();
    let scratch = StorePath::from_parts([1; 20], original.name()).unwrap();
    let paths = BTreeMap::from([("out".into(), scratch.clone()), ("dev".into(), dev.clone())]);
    let rewrites = OutputRewrites::for_derivation(&drv, &paths).unwrap();
    let expected = store.render_path(&scratch);
    assert_eq!(rewrites.argument(drv.arguments()[0].clone()), expected);
    assert_eq!(rewrites.argument(store.render_path(&original)), expected);
    let old = nixbase32::encode(original.digest());
    let new = nixbase32::encode(scratch.digest());
    assert_eq!(rewrites.argument(old.clone()), new);
    assert_eq!(rewrites.argument(old[1..].to_owned()), &old[1..]);
    let mut env = drv.environment().clone();
    env.insert("passAsFile".into(), format!("payload{old}").into_bytes());
    env.insert(
        format!("payload{old}"),
        [&[0xff][..], old.as_bytes(), old.as_bytes(), &[0]].concat(),
    );
    let entries = rewrites
        .bindings(env)
        .map(|b| (b.variable.clone(), b))
        .collect::<BTreeMap<_, _>>();
    assert_eq!(entries["out"].value, expected.as_bytes());
    assert_eq!(entries["dev"].value, store.render_path(&dev).as_bytes());
    let file = &entries[&format!("payload{new}Path")];
    assert!(file.file.is_some());
    assert_eq!(
        file.value,
        [&[0xff][..], new.as_bytes(), new.as_bytes(), &[0]].concat()
    );
}

#[test]
fn redirects_require_matching_outputs_and_store_path_names() {
    let drv = DerivationBuilder::new("pkg", "system", "/builder")
        .input_addressed_output("out")
        .structured_attrs(StructuredAttrs::from_json_bytes(b"{}").unwrap())
        .build()
        .unwrap();
    let renamed = StorePath::from_parts([1; 20], "renamed").unwrap();
    for paths in [BTreeMap::new(), BTreeMap::from([("out".into(), renamed)])] {
        assert!(matches!(
            OutputRewrites::for_derivation(&drv, &paths),
            Err(Error::InvalidDerivation(_))
        ));
        assert!(matches!(
            drv.structured_attrs_files_with_output_paths(&paths),
            Err(Error::StructuredAttrs(_))
        ));
    }
}

#[test]
fn redirects_reject_chains_and_cycles() {
    let drv = DerivationBuilder::new("pkg", "system", "/builder")
        .input_addressed_output("out")
        .input_addressed_output("dev")
        .structured_attrs(StructuredAttrs::from_json_bytes(b"{}").unwrap())
        .build()
        .unwrap();
    let out = drv.resolved_output("out").unwrap().path.unwrap();
    let dev = drv.resolved_output("dev").unwrap().path.unwrap();
    for dev_hash in [[1; 20], *out.digest()] {
        let paths = BTreeMap::from([
            (
                "out".into(),
                StorePath::from_parts(*dev.digest(), out.name()).unwrap(),
            ),
            (
                "dev".into(),
                StorePath::from_parts(dev_hash, dev.name()).unwrap(),
            ),
        ]);
        assert!(matches!(
            OutputRewrites::for_derivation(&drv, &paths),
            Err(Error::InvalidDerivation(_))
        ));
        assert!(matches!(
            drv.structured_attrs_files_with_output_paths(&paths),
            Err(Error::StructuredAttrs(_))
        ));
    }
}

#[test]
fn redirected_fixed_output_hashes_reach_both_structured_files() {
    let drv = DerivationBuilder::new("pkg", "system", "/builder")
        .output("out", OutputSpec::Fixed(CAHash::Text([0; 32])))
        .build()
        .unwrap();
    let original = drv.resolved_output("out").unwrap().path.unwrap();
    let attrs = serde_json::json!({"alias":original.to_absolute_path()});
    let drv = drv
        .into_builder()
        .structured_attrs(
            StructuredAttrs::from_json_bytes(serde_json::to_vec(&attrs).unwrap()).unwrap(),
        )
        .build()
        .unwrap();
    let scratch = StorePath::from_parts([1; 20], "pkg").unwrap();
    let paths = BTreeMap::from([("out".into(), scratch.clone())]);
    let files = drv
        .structured_attrs_files_with_output_paths(&paths)
        .unwrap()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&files.json).unwrap();
    assert_eq!(json["alias"], scratch.to_absolute_path());
    assert_eq!(json["alias"], json["outputs"]["out"]);
    assert!(
        String::from_utf8(files.shell)
            .unwrap()
            .contains(&format!("declare alias='{scratch}'"))
    );
}

#[test]
fn pass_as_file_matches_exact_tokens_and_keeps_assignment_order() {
    let rewrites = OutputRewrites::new(&StoreDir::default(), &BTreeMap::new()).unwrap();
    let env = BTreeMap::from([
        ("payload".into(), vec![]),
        ("payloadPath".into(), b"override".to_vec()),
        ("passAsFile".into(), b"payload \xff a\x0bb".to_vec()),
        ("a".into(), vec![0xff]),
        ("\u{fffd}".into(), vec![1]),
    ]);
    let entries = rewrites.bindings(env).collect::<Vec<_>>();
    assert_eq!(entries.iter().filter(|e| e.file.is_some()).count(), 1);
    let mut payloads = entries.iter().filter(|e| e.variable == "payloadPath");
    let file = payloads.next().unwrap();
    assert!(file.file.is_some());
    assert!(file.value.is_empty());
    let last = payloads.next().unwrap();
    assert!(last.file.is_none());
    assert_eq!(last.value, b"override");
}

#[test]
fn expansion_is_single_pass_and_rejects_bad_names() {
    let key = store_path::hash_placeholder("out");
    let store = StoreDir::new(format!("{key}/store")).unwrap();
    let path = StorePath::from_parts([1; 20], "example").unwrap();
    let paths = BTreeMap::from([("out".into(), path.clone())]);
    let rewrites = OutputRewrites::new(&store, &paths).unwrap();
    assert_eq!(rewrites.argument(key), store.render_path(&path));
    let invalid = BTreeMap::from([("bad name".into(), path)]);
    assert!(matches!(
        OutputRewrites::new(&store, &invalid),
        Err(Error::InvalidStorePath(
            store_path::Error::InvalidOutputName(_)
        ))
    ));
}

#[test]
fn tracked_arguments_and_structured_attrs_agree_for_floating_outputs() {
    let attrs = serde_json::json!({"alias": store_path::hash_placeholder("out")});
    let drv = DerivationBuilder::new("pkg", "system", "/builder")
        .output(
            "out",
            OutputSpec::Floating {
                method: ContentAddressMethod::Nar,
                hash_algorithm: HashAlgorithm::Sha256,
            },
        )
        .argument(Argument::output("out"))
        .structured_attrs(
            StructuredAttrs::from_json_bytes(serde_json::to_vec(&attrs).unwrap()).unwrap(),
        )
        .build()
        .unwrap();
    let scratch = StorePath::from_parts([1; 20], "pkg").unwrap();
    let paths = BTreeMap::from([("out".into(), scratch)]);
    let rewrites = OutputRewrites::for_derivation(&drv, &paths).unwrap();
    let files = drv
        .structured_attrs_files_with_output_paths(&paths)
        .unwrap()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&files.json).unwrap();
    assert_eq!(json["alias"], rewrites.argument(drv.arguments()[0].clone()));
    assert_eq!(json["outputs"]["out"], json["alias"]);
}
