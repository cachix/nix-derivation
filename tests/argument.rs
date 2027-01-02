use std::collections::BTreeSet;

use nix_derivation::{
    Argument, BuilderValue, CAHash, DerivationBuilder, Error, InputDerivation, InputDerivationHash,
    MAX_DYNAMIC_INPUT_DEPTH, OutputSpec, StoreDir, StorePath, ValidatedDerivation, store_path,
};

fn path(id: u8, name: &str) -> StorePath {
    StorePath::from_parts([id; 20], name).unwrap()
}

#[test]
fn render_exposes_final_inputs_before_resolving_hashes() {
    let dir = StoreDir::new("/alt/store").unwrap();
    let tool = path(1, "compiler");
    let headers = path(2, "headers.drv");
    let builder = DerivationBuilder::new_in_store(
        dir.clone(),
        "example",
        "x",
        Argument::source(tool.clone()).suffix("/bin/cc"),
    )
    .input_derivation(headers.clone(), InputDerivation::new(["out"]))
    .argument(Argument::input(headers.clone(), "dev").prefix("-I"))
    .environment("FLAGS", Argument::bytes([0xff]))
    .environment("out", Argument::source(path(3, "overwritten")))
    .input_addressed_output("out");

    let rendered = builder.clone().render().unwrap();
    assert_eq!(rendered.store_dir(), &dir);
    assert_eq!(rendered.input_sources(), &BTreeSet::from([tool.clone()]));
    assert_eq!(rendered.input_derivations().len(), 1);
    assert_eq!(
        rendered.input_derivations()[&headers],
        InputDerivation::new(["dev", "out"])
    );

    let direct = builder.build_with_input_hashes(|_| [9; 32]).unwrap();
    let mut lookups = Vec::new();
    let finished = rendered
        .try_build_with_input_hashes(|input| {
            lookups.push(input.clone());
            Ok::<_, ()>([9; 32])
        })
        .unwrap();
    assert_eq!(lookups, [headers]);
    assert_eq!(
        finished.builder(),
        format!("{}/bin/cc", dir.render_path(&tool))
    );
    assert_eq!(finished.environment()["FLAGS"], [0xff]);
    assert_eq!(finished.to_aterm_bytes(), direct.to_aterm_bytes());
    assert_eq!(finished.drv_path(), direct.drv_path());
}

#[test]
fn render_checks_structure_and_preserves_resolver_errors() {
    let builder = DerivationBuilder::new("example", "x", "/builder");
    assert!(builder.clone().render().is_err());
    let dep = path(1, "dep.drv");
    let rendered = builder
        .input_addressed_output("out")
        .argument(Argument::input(dep.clone(), "out"))
        .render()
        .unwrap();
    assert!(matches!(
        rendered.try_build_with_input_hashes(|_| Err::<[u8; 32], _>("missing")),
        Err(nix_derivation::InputResolutionError::Resolve { path, error: "missing" }) if path == dep
    ));
}

#[test]
fn build_uses_final_output_declarations_and_collects_inputs_before_hashing() {
    let tool = path(1, "compiler");
    let producer = path(2, "dep.drv");
    let mut builder = DerivationBuilder::new(
        "example",
        "x",
        Argument::source(tool.clone()).suffix("/bin/cc"),
    )
    .argument("-o")
    .argument(Argument::output("dev"))
    .environment("DEP", Argument::input(producer.clone(), "out"))
    .input_addressed_output("out");
    assert!(matches!(builder.arguments()[1], BuilderValue::Tracked(_)));
    assert!(builder.input_derivations().is_empty());
    assert!(builder.input_sources().is_empty());
    assert!(matches!(
        builder.clone().build(),
        Err(Error::InvalidDerivation(_))
    ));

    builder = builder.input_addressed_output("dev");
    assert!(
        matches!(builder.clone().build(), Err(Error::MissingInputHash { path }) if path == producer)
    );
    let drv = builder
        .clone()
        .try_build_with_input_hashes(|input| {
            assert_eq!(input, &producer);
            Ok::<_, ()>(InputDerivationHash::Deferred)
        })
        .unwrap();
    assert_eq!(drv.builder(), format!("{tool}/bin/cc"));
    assert!(drv.input_sources().contains(&tool));
    assert_eq!(drv.arguments()[1], store_path::hash_placeholder("dev"));
    builder.outputs_mut().remove("dev");
    assert!(matches!(
        builder.try_build_with_input_hashes(|_| -> Result<[u8; 32], ()> {
            panic!("invalid arguments must fail before looking up inputs")
        }),
        Err(nix_derivation::InputResolutionError::Derivation(
            Error::InvalidDerivation(_)
        ))
    ));
}

#[test]
fn replaced_or_removed_values_leave_no_dependencies_or_errors() {
    let kept = path(1, "explicit");
    let mut builder = DerivationBuilder::new("example", "x", Argument::source(path(2, "unused")))
        .argument(Argument::output("removed"))
        .argument(Argument::input(path(3, "unused.drv"), "dev"))
        .environment("OLD", Argument::input(path(4, "other.drv"), "out"))
        .environment("BAD", Argument::bytes([0]))
        .environment("REMOVED", Argument::source(path(5, "removed")))
        .input_source(kept.clone())
        .input_addressed_output("out")
        .executable("/bin/sh")
        .environment("OLD", "final");
    builder.arguments_mut().clear();
    builder.environment_mut().remove("REMOVED");
    builder.environment_mut().insert("BAD".into(), b"ok".into());
    let drv = builder.build().unwrap();
    let explicit = DerivationBuilder::new("example", "x", "/bin/sh")
        .input_source(kept)
        .environment("OLD", "final")
        .environment("BAD", "ok")
        .input_addressed_output("out")
        .build()
        .unwrap();
    assert_eq!(drv, explicit);
}

#[test]
fn automatic_output_bindings_discard_overwritten_dependencies() {
    for spec in [
        OutputSpec::InputAddressed,
        OutputSpec::Fixed(CAHash::Text([1; 32])),
    ] {
        let builder = DerivationBuilder::new("example", "x", "/bin/sh").output("out", spec);
        let expected = builder.clone().build().unwrap();
        let actual = builder
            .environment("out", Argument::input(path(2, "unused.drv"), "out"))
            .build()
            .unwrap();
        assert_eq!(actual, expected);
    }
}

#[test]
fn tracked_values_produce_the_same_recipe_as_explicit_inputs() {
    let dir = StoreDir::new("/alt/store").unwrap();
    let tool = path(1, "compiler");
    let headers_drv = path(2, "headers.drv");
    let headers = path(3, "headers-dev");
    let base = DerivationBuilder::new_in_store(dir.clone(), "example", "x", "/unused")
        .input_addressed_output("out");
    let executable = Argument::source(tool.clone()).suffix("/bin/cc");
    let tracked = base
        .clone()
        .executable(executable)
        .argument(
            Argument::input(headers_drv.clone(), "dev")
                .with_path(headers.clone())
                .prefix("-I")
                .suffix("/include"),
        )
        .environment(
            "flags",
            Argument::concat([
                Argument::bytes([0xff]),
                Argument::source(tool.clone()),
                Argument::output("out"),
            ]),
        )
        .build_with_input_hashes(|_| [9; 32])
        .unwrap();

    let explicit = base
        .executable(format!("{}/bin/cc", dir.render_path(&tool)))
        .input_source(tool.clone())
        .input_derivation(headers_drv, InputDerivation::new(["dev"]))
        .argument(format!("-I{}/include", dir.render_path(&headers)))
        .environment(
            "flags",
            [
                &[0xff][..],
                dir.render_path(&tool).as_bytes(),
                store_path::hash_placeholder("out").as_bytes(),
            ]
            .concat(),
        );
    let explicit = explicit.build_with_input_hashes(|_| [9; 32]).unwrap();
    assert_eq!(tracked.to_aterm_bytes(), explicit.to_aterm_bytes());
    assert_eq!(tracked.drv_path(), explicit.drv_path());
}

#[test]
fn from_output_uses_declared_paths_in_the_producers_store() {
    let dir = StoreDir::new("/alt/store").unwrap();
    let base = DerivationBuilder::new_in_store(dir.clone(), "producer", "x", "/builder");
    for (name, producer) in [
        (
            "dev",
            base.clone().input_addressed_output("dev").build().unwrap(),
        ),
        (
            "out",
            base.output("out", OutputSpec::Fixed(CAHash::Text([7; 32])))
                .build()
                .unwrap(),
        ),
    ] {
        let output = producer.resolved_output(name).unwrap().path.unwrap();
        let arg = Argument::from_output(&producer, name).unwrap();
        let consumer = DerivationBuilder::new_in_store(dir.clone(), "consumer", "x", "/builder")
            .argument(arg.clone())
            .input_addressed_output("out")
            .build_with_input_hashes(|_| [9; 32])
            .unwrap();
        assert_eq!(consumer.arguments(), [dir.render_path(&output)]);
        assert_eq!(
            consumer.input_derivations()[&producer.drv_path()],
            InputDerivation::new([name])
        );
        assert!(consumer.input_sources().is_empty());
        assert!(Argument::from_output(&producer, "missing").is_err());
        assert!(
            DerivationBuilder::new("other", "x", "/builder")
                .argument(arg)
                .input_addressed_output("out")
                .build_with_input_hashes(|_| [9; 32])
                .is_err()
        );
    }
}

#[test]
fn from_output_preserves_deferred_dependencies_until_resolution() {
    let producer = DerivationBuilder::new("producer", "x", "/builder")
        .input_addressed_output("out")
        .input_derivation(path(1, "dep.drv"), InputDerivation::new(["out"]))
        .build_with_input_hashes(|_| InputDerivationHash::Deferred)
        .unwrap();
    let arg = Argument::from_output(&producer, "out").unwrap();
    let consumer = DerivationBuilder::new("consumer", "x", "/builder")
        .input_addressed_output("out")
        .argument(arg.suffix("/bin"))
        .environment("TOOL", Argument::input(producer.drv_path(), "out"))
        .build_with_input_hashes(|_| InputDerivationHash::Deferred)
        .unwrap();
    let placeholder = store_path::downstream_placeholder(&producer.drv_path(), ["out"]).unwrap();
    assert_eq!(consumer.arguments(), [format!("{placeholder}/bin")]);
    assert_eq!(consumer.environment()["TOOL"], placeholder.as_bytes());
    let resolved = consumer
        .try_resolve_dynamic_inputs(|request| {
            assert_eq!(request.components(), (&producer.drv_path(), vec!["out"]));
            Ok::<_, ()>(path(2, "tool"))
        })
        .unwrap();
    assert_eq!(resolved.arguments(), [format!("{}/bin", path(2, "tool"))]);
}

#[test]
fn with_path_requires_one_manual_input() {
    let builder = DerivationBuilder::new("example", "x", "/builder").input_addressed_output("out");
    let producer = builder.clone().build().unwrap();
    let input = Argument::input(producer.drv_path(), "out");
    let known = path(2, "declared");
    for invalid in [
        Argument::source(known.clone()),
        Argument::concat([input.clone(), input.clone()]),
        input.with_path(known.clone()),
        Argument::from_output(&producer, "out").unwrap(),
    ] {
        assert!(
            builder
                .clone()
                .argument(invalid.with_path(known.clone()))
                .build_with_input_hashes(|_| [9; 32])
                .is_err()
        );
    }
    let nested = Argument::input_chain(path(3, "base.drv"), ["generated", "dev"])
        .prefix("-I")
        .with_path(known.clone())
        .suffix("/include");
    let drv = builder.argument(nested).build().unwrap();
    assert_eq!(drv.arguments(), [format!("-I{known}/include")]);
}

#[test]
fn shared_dynamic_inputs_merge_and_resolve_across_fields() {
    let base = path(1, "base.drv");
    let dev = Argument::input_chain(base.clone(), ["generated", "dev"]);
    let out = Argument::input_chain(base.clone(), ["generated", "out"]);
    let drv = DerivationBuilder::new("example", "x", "/builder")
        .input_addressed_output("out")
        .executable(out.clone().suffix("/bin/cc"))
        .argument(dev.clone().suffix("/lib"))
        .environment("DEV", dev)
        .environment("OUT", out)
        .input_derivation(base.clone(), InputDerivation::new(["manual"]))
        .build()
        .unwrap();
    let input = &drv.input_derivations()[&base];
    assert_eq!(input.outputs(), &BTreeSet::from(["manual".to_owned()]));
    assert_eq!(
        input.dynamic_outputs()["generated"],
        InputDerivation::new(["dev", "out"])
    );
    assert_eq!(
        ValidatedDerivation::from_aterm_bytes(&drv.to_aterm_bytes(), "example").unwrap(),
        drv
    );
    let resolved = drv
        .try_resolve_dynamic_inputs(|request| {
            Ok::<_, ()>(match request.components().1.as_slice() {
                ["manual"] => path(2, "manual"),
                ["generated", "dev"] => path(3, "headers"),
                ["generated", "out"] => path(4, "binary"),
                chain => panic!("unexpected lookup {chain:?}"),
            })
        })
        .unwrap();
    assert_eq!(resolved.builder(), format!("{}/bin/cc", path(4, "binary")));
    assert_eq!(
        resolved.arguments(),
        [format!("{}/lib", path(3, "headers"))]
    );
    assert_eq!(
        resolved.environment()["DEV"],
        path(3, "headers").to_string().as_bytes()
    );
    assert_eq!(
        resolved.environment()["OUT"],
        path(4, "binary").to_string().as_bytes()
    );
    assert_eq!(resolved.input_sources().len(), 3);
}

#[test]
fn invalid_chains_leave_existing_requests_untouched() {
    let mut input = InputDerivation::new(["a"]);
    assert!(input.insert_output_chain(["a", "out"]).unwrap());
    assert!(!input.insert_output_chain(["a", "out"]).unwrap());
    assert!(input.outputs().contains("a"));
    let before = input.clone();
    assert!(input.insert_output_chain(Vec::<String>::new()).is_err());
    assert!(input.insert_output_chain(["new", "bad name"]).is_err());
    assert!(
        input
            .insert_output_chain(vec!["out"; MAX_DYNAMIC_INPUT_DEPTH + 2])
            .is_err()
    );
    assert_eq!(input, before);
    assert!(
        input
            .insert_output_chain(vec!["out"; MAX_DYNAMIC_INPUT_DEPTH + 1])
            .unwrap()
    );
    assert_eq!(input.max_depth(), MAX_DYNAMIC_INPUT_DEPTH);
}

#[test]
fn executable_rejects_references_to_its_own_outputs() {
    let builder = DerivationBuilder::new("example", "x", "/builder").input_addressed_output("out");
    for executable in [
        Argument::output("out"),
        Argument::concat([Argument::output("out"), "/bin/cc".into()]),
    ] {
        assert!(matches!(
            builder.clone().executable(executable).build(),
            Err(Error::InvalidDerivation(_))
        ));
    }
}

#[test]
fn tracked_environment_rejects_nul_and_equals_in_keys() {
    let builder = DerivationBuilder::new("example", "x", "/builder").input_addressed_output("out");
    for key in ["A\0B", "A=B"] {
        assert!(matches!(
            builder
                .clone()
                .environment(key, Argument::from("value"))
                .build(),
            Err(Error::InvalidDerivation(_))
        ));
    }
    let drv = builder
        .environment("flags", Argument::from("A=B"))
        .build()
        .unwrap();
    assert_eq!(drv.environment()["flags"], b"A=B");
}

#[test]
fn tracked_values_reject_invalid_bindings() {
    let builder =
        || DerivationBuilder::new("example", "x", "/builder").input_addressed_output("out");
    assert!(matches!(
        builder().argument(Argument::bytes([0xff])).build(),
        Err(Error::InvalidUtf8 { .. })
    ));
    assert!(
        builder()
            .executable(Argument::bytes([0xff]))
            .build()
            .is_err()
    );
    assert!(
        builder()
            .environment("key", Argument::bytes([0]))
            .build_with_input_hashes(|_| [9; 32])
            .is_err()
    );
    assert!(
        builder()
            .argument(Argument::output("missing"))
            .build()
            .is_err()
    );
    assert!(
        builder()
            .argument(Argument::input(path(1, "source"), "out").with_path(path(2, "out")))
            .build_with_input_hashes(|_| [9; 32])
            .is_err()
    );
    assert!(
        builder()
            .argument(Argument::input(path(1, "base.drv"), "*"))
            .build_with_input_hashes(|_| [9; 32])
            .is_err()
    );
}
