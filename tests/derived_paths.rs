use nix_derivation::{
    DerivedPath, DrvOutput, DrvOutputParseError, OutputSelection, SingleDerivedPath, StoreDir,
    StorePath,
};

const BASE: &str = "00000000000000000000000000000000-producer.drv";

fn path() -> StorePath {
    StorePath::from_basename(BASE.as_bytes()).unwrap()
}

#[test]
fn derivation_output_ids_support_basename_and_store_aware_forms() {
    let id: DrvOutput = format!("{BASE}^out").parse().unwrap();
    assert_eq!(id, DrvOutput::new(path(), "out").unwrap());
    assert_eq!(id.to_string(), format!("{BASE}^out"));

    let store = StoreDir::new("/gnu/store").unwrap();
    let id = DrvOutput::parse_in(&store, &format!("/gnu/store/{BASE}^dev")).unwrap();
    assert_eq!(id, DrvOutput::new(path(), "dev").unwrap());
    assert_eq!(id.render(&store), format!("/gnu/store/{BASE}^dev"));

    assert_eq!(
        DrvOutput::parse("not-an-id"),
        Err(DrvOutputParseError::MissingSeparator)
    );
    assert!(matches!(
        DrvOutput::parse_in(&store, &format!("/nix/store/{BASE}^out")),
        Err(DrvOutputParseError::InvalidDerivationPath { .. })
    ));
}

#[test]
fn single_derived_paths_preserve_dynamic_chains() {
    let store = StoreDir::new("/gnu/store").unwrap();
    let parsed =
        SingleDerivedPath::parse_in(&store, &format!("/gnu/store/{BASE}^generated^out")).unwrap();
    let (base, outputs) = parsed.components();

    assert_eq!(base, &path());
    assert_eq!(outputs, ["generated", "out"]);
    assert_eq!(
        parsed.render(&store),
        format!("/gnu/store/{BASE}^generated^out")
    );
    assert_eq!(
        parsed.render_legacy(&store),
        format!("/gnu/store/{BASE}!generated!out")
    );
}

#[test]
fn transport_form_parses_without_owning_store_policy() {
    let parsed: SingleDerivedPath<String> =
        SingleDerivedPath::<String>::parse("remote/store/path^generated^out").unwrap();
    assert_eq!(parsed.components().0, "remote/store/path");
    assert_eq!(parsed.components().1, ["generated", "out"]);
    assert_eq!(parsed.to_string(), "remote/store/path^generated^out");
}

#[test]
fn multi_derived_paths_parse_outputs_specs() {
    let store = StoreDir::default();
    let named =
        DerivedPath::parse_in(&store, &format!("/nix/store/{BASE}^generated^dev,out,dev")).unwrap();
    assert_eq!(
        named,
        DerivedPath::Built {
            drv_path: SingleDerivedPath::Built {
                drv_path: Box::new(SingleDerivedPath::Opaque(path())),
                output: "generated".parse().unwrap(),
            },
            outputs: OutputSelection::named(["dev", "out"]).unwrap(),
        }
    );
    assert_eq!(
        named.render(&store),
        format!("/nix/store/{BASE}^generated^dev,out")
    );
    assert_eq!(
        named.to_string(),
        format!("/nix/store/{BASE}^generated^dev,out")
    );

    let all = DerivedPath::parse_in(&store, &format!("/nix/store/{BASE}^*")).unwrap();
    assert!(matches!(
        all,
        DerivedPath::Built {
            outputs: OutputSelection::All,
            ..
        }
    ));
}

#[test]
fn opaque_and_invalid_paths_are_distinguished() {
    let store = StoreDir::default();
    assert_eq!(
        DerivedPath::parse_in(&store, &format!("/nix/store/{BASE}")).unwrap(),
        DerivedPath::Opaque(path())
    );
    assert!(SingleDerivedPath::parse_in(&store, "not-in-store^out").is_err());
    assert!(DerivedPath::parse_in(&store, &format!("/nix/store/{BASE}^bad output")).is_err());
}

#[test]
fn legacy_forms_parse_and_round_trip() {
    let store = StoreDir::new("/gnu/store").unwrap();
    let single_text = format!("/gnu/store/{BASE}!generated!out");
    let single = SingleDerivedPath::parse_legacy_in(&store, &single_text).unwrap();
    assert_eq!(single.render_legacy(&store), single_text);
    assert_eq!(
        single.render(&store),
        format!("/gnu/store/{BASE}^generated^out")
    );

    let transport = SingleDerivedPath::<String>::parse_legacy("remote/path!generated!out").unwrap();
    assert_eq!(transport.components().0, "remote/path");
    assert_eq!(transport.components().1, ["generated", "out"]);

    let derived_text = format!("/gnu/store/{BASE}!generated!dev,out");
    let derived = DerivedPath::parse_legacy_in(&store, &derived_text).unwrap();
    assert_eq!(derived.render_legacy(&store), derived_text);
    assert_eq!(
        derived.render(&store),
        format!("/gnu/store/{BASE}^generated^dev,out")
    );
}

#[test]
fn from_str_uses_the_default_store() {
    let single: SingleDerivedPath = format!("/nix/store/{BASE}^out").parse().unwrap();
    assert_eq!(single.base(), &path());
    assert_eq!(single.to_string(), format!("/nix/store/{BASE}^out"));

    let derived: DerivedPath = format!("/nix/store/{BASE}^dev,out").parse().unwrap();
    assert_eq!(derived.base(), &path());
    assert_eq!(derived.to_string(), format!("/nix/store/{BASE}^dev,out"));

    let output: DrvOutput = format!("{BASE}^out").parse().unwrap();
    assert_eq!(output.drv_path(), &path());
    assert_eq!(output.output_name(), "out");
}

#[test]
fn opaque_and_all_output_forms_render_exactly() {
    let store = StoreDir::default();
    let opaque = DerivedPath::Opaque(path());
    assert_eq!(opaque.render(&store), format!("/nix/store/{BASE}"));
    assert_eq!(opaque.render_legacy(&store), format!("/nix/store/{BASE}"));
    assert_eq!(opaque.to_string(), format!("/nix/store/{BASE}"));

    let all = DerivedPath::Built {
        drv_path: SingleDerivedPath::Opaque(path()),
        outputs: OutputSelection::All,
    };
    assert_eq!(all.render(&store), format!("/nix/store/{BASE}^*"));
    assert_eq!(all.render_legacy(&store), format!("/nix/store/{BASE}!*"));
    assert_eq!(all.to_string(), format!("/nix/store/{BASE}^*"));
}

#[test]
fn derived_paths_round_trip_in_an_alternate_store() {
    let store = StoreDir::new("/gnu/store").unwrap();
    let modern = format!("/gnu/store/{BASE}^generated^dev,out");
    let parsed = DerivedPath::parse_in(&store, &modern).unwrap();
    assert_eq!(parsed.render(&store), modern);
    assert_eq!(
        DerivedPath::parse_in(&store, &parsed.render(&store)).unwrap(),
        parsed
    );

    let legacy = format!("/gnu/store/{BASE}!generated!dev,out");
    assert_eq!(parsed.render_legacy(&store), legacy);
    assert_eq!(
        DerivedPath::parse_legacy_in(&store, &parsed.render_legacy(&store)).unwrap(),
        parsed
    );
    assert!(DerivedPath::parse_in(&StoreDir::default(), &modern).is_err());
}

#[test]
fn malformed_output_specs_are_rejected() {
    let store = StoreDir::default();
    for outputs in ["", ",out", "out,", "out,,dev", "*,out", "bad output"] {
        let value = format!("/nix/store/{BASE}^{outputs}");
        assert!(
            DerivedPath::parse_in(&store, &value).is_err(),
            "accepted malformed outputs spec {outputs:?}"
        );
    }
}

#[test]
fn base_follows_nested_paths() {
    let nested = SingleDerivedPath::Built {
        drv_path: Box::new(SingleDerivedPath::Built {
            drv_path: Box::new(SingleDerivedPath::Opaque(path())),
            output: "generated".parse().unwrap(),
        }),
        output: "out".parse().unwrap(),
    };
    assert_eq!(nested.base(), &path());

    let derived = DerivedPath::Built {
        drv_path: nested,
        outputs: OutputSelection::named(["out"]).unwrap(),
    };
    assert_eq!(derived.base(), &path());
    assert_eq!(DerivedPath::Opaque(path()).base(), &path());
}

#[test]
fn moderately_deep_dynamic_chains_remain_iterable() {
    let store = StoreDir::default();
    let value = format!("/nix/store/{BASE}{}", "^out".repeat(256));
    let parsed = SingleDerivedPath::parse_in(&store, &value).unwrap();
    let (base, outputs) = parsed.components();
    assert_eq!(base, &path());
    assert_eq!(outputs.len(), 256);
    assert!(outputs.iter().all(|output| *output == "out"));
    assert_eq!(parsed.render(&store), value);
}

#[test]
fn json_matches_nix_derived_path_shapes() {
    let opaque = SingleDerivedPath::Opaque(path());
    assert_eq!(
        serde_json::to_value(&opaque).unwrap(),
        serde_json::json!(BASE)
    );

    let nested = SingleDerivedPath::Built {
        drv_path: Box::new(SingleDerivedPath::Built {
            drv_path: Box::new(opaque),
            output: "generated".parse().unwrap(),
        }),
        output: "out".parse().unwrap(),
    };
    assert_eq!(
        serde_json::to_value(&nested).unwrap(),
        serde_json::json!({
            "drvPath": {
                "drvPath": BASE,
                "output": "generated",
            },
            "output": "out",
        })
    );

    let named = DerivedPath::Built {
        drv_path: nested,
        outputs: OutputSelection::named(["out", "dev", "out"]).unwrap(),
    };
    assert_eq!(
        serde_json::to_value(&named).unwrap(),
        serde_json::json!({
            "drvPath": {
                "drvPath": {
                    "drvPath": BASE,
                    "output": "generated",
                },
                "output": "out",
            },
            "outputs": ["dev", "out"],
        })
    );

    let all = DerivedPath::Built {
        drv_path: SingleDerivedPath::Opaque(path()),
        outputs: OutputSelection::All,
    };
    assert_eq!(
        serde_json::to_value(&all).unwrap(),
        serde_json::json!({"drvPath": BASE, "outputs": ["*"]})
    );

    assert_eq!(
        serde_json::to_value(DerivedPath::Opaque(path())).unwrap(),
        serde_json::json!(BASE)
    );

    let transport = SingleDerivedPath::Built {
        drv_path: Box::new(SingleDerivedPath::Opaque("remote/path".to_owned())),
        output: "out".parse().unwrap(),
    };
    assert_eq!(
        serde_json::to_value(transport).unwrap(),
        serde_json::json!({"drvPath": "remote/path", "output": "out"})
    );

    let output = DrvOutput::new(path(), "out").unwrap();
    assert_eq!(
        serde_json::to_value(&output).unwrap(),
        serde_json::json!({"drvPath": BASE, "outputName": "out"})
    );
    assert_eq!(
        serde_json::to_string(&output).unwrap(),
        format!(r#"{{"drvPath":"{BASE}","outputName":"out"}}"#)
    );
}

#[test]
fn selections_are_canonical_for_equality_hashing_and_rendering() {
    let named = OutputSelection::named(["out", "dev", "out"]).unwrap();
    let parsed = "dev,out".parse::<OutputSelection>().unwrap();
    assert_eq!(
        std::collections::HashSet::from([named.clone(), parsed]).len(),
        1
    );
    let path = DerivedPath::Built {
        drv_path: SingleDerivedPath::Opaque(path()),
        outputs: named,
    };
    assert_eq!(path.to_string().parse::<DerivedPath>().unwrap(), path);
    assert!(OutputSelection::named([] as [&str; 0]).is_err());
    assert_eq!(
        "*".parse::<OutputSelection>().unwrap(),
        OutputSelection::All
    );
}

#[test]
fn single_outputs_and_intermediate_edges_are_checked() {
    for bad in ["", "*", "drv", "__json", "a,b", "bad name"] {
        assert!(DrvOutput::new(path(), bad).is_err());
        assert!(
            format!("/nix/store/{BASE}^{bad}^out")
                .parse::<DerivedPath>()
                .is_err()
        );
        assert!(SingleDerivedPath::<String>::parse(&format!("base^{bad}")).is_err());
        assert!(nix_derivation::OutputName::new(bad).is_err());
    }
    let deep = format!("/nix/store/{BASE}{}", "^out".repeat(258));
    assert!(deep.parse::<SingleDerivedPath>().is_err());
}

#[test]
fn single_and_multiple_selections_share_a_depth_limit() {
    let edge = format!("/nix/store/{BASE}{}", "^out".repeat(257));
    assert!(edge.parse::<SingleDerivedPath>().is_ok());
    assert!(edge.parse::<DerivedPath>().is_ok());
    let too_deep = format!("{edge}^out");
    assert!(too_deep.parse::<SingleDerivedPath>().is_err());
    assert!(too_deep.parse::<DerivedPath>().is_err());
}

#[test]
fn separators_in_store_directories_are_part_of_the_base() {
    let store = StoreDir::new("/test^dir/!store").unwrap();
    let base = store.render_path(&path());
    assert_eq!(
        DerivedPath::parse_in(&store, &base).unwrap(),
        DerivedPath::Opaque(path())
    );
    let value = format!("{base}^gen^dev,out");
    let parsed = DerivedPath::parse_in(&store, &value).unwrap();
    assert_eq!(parsed.render(&store), value);
    assert_eq!(
        DerivedPath::parse_legacy_in(&store, &parsed.render_legacy(&store)).unwrap(),
        parsed
    );
}

#[test]
fn mapping_a_transport_base_preserves_selections_and_chains() {
    let store = StoreDir::new("/alt^store/!test").unwrap();
    let base = store.render_path(&path());
    let parse = |s: &String| store.parse_path(s.as_bytes());
    let opaque = DerivedPath::Opaque(base.clone());
    assert_eq!(
        opaque.try_map_base(parse).unwrap(),
        DerivedPath::Opaque(path())
    );

    for selection in [
        OutputSelection::All,
        OutputSelection::named(["dev", "out"]).unwrap(),
    ] {
        let request = DerivedPath::Built {
            drv_path: SingleDerivedPath::Built {
                drv_path: Box::new(SingleDerivedPath::Opaque(base.clone())),
                output: "generated".parse().unwrap(),
            },
            outputs: selection.clone(),
        };
        let mapped = request.try_map_base(parse).unwrap();
        assert_eq!(
            mapped.render(&store),
            format!("{base}^generated^{selection}")
        );
        assert_eq!(
            request.try_map_base(|_| Err::<StorePath, _>("bad base")),
            Err("bad base")
        );
    }
    let chain = SingleDerivedPath::<String>::parse("remote^first^second").unwrap();
    let mapped = chain
        .try_map_base(|s| {
            assert_eq!(s, "remote");
            Ok::<_, ()>(path())
        })
        .unwrap();
    assert_eq!(mapped.components(), (&path(), vec!["first", "second"]));
}

#[test]
fn input_requests_group_direct_outputs_and_follow_generated_derivations() {
    let mut input = nix_derivation::InputDerivation::new(["out", "a"]);
    input.insert_output_chain(["a", "nested", "out"]).unwrap();
    input.insert_output_chain(["a", "nested", "dev"]).unwrap();
    input.insert_output_chain(["b", "tool"]).unwrap();
    let base = path();
    let requests = input
        .requests(&base)
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let store = StoreDir::default();
    let base = store.render_path(&base);
    assert_eq!(
        requests
            .iter()
            .map(|req| req.render(&store))
            .collect::<Vec<_>>(),
        [
            format!("{base}^a,out"),
            format!("{base}^a^nested^dev,out"),
            format!("{base}^b^tool")
        ]
    );
}

#[test]
fn input_requests_skip_empty_nodes_and_validate_names() {
    use nix_derivation::{InputDerivation, store_path::Error};
    let base = path();
    assert!(InputDerivation::default().requests(&base).next().is_none());
    for input in [
        InputDerivation::new(["bad name"]),
        InputDerivation::default()
            .with_dynamic_output("bad name", InputDerivation::default())
            .unwrap(),
        InputDerivation::default()
            .with_dynamic_output("bad name", InputDerivation::new(["out"]))
            .unwrap(),
    ] {
        assert_eq!(
            input.requests(&base).next().unwrap(),
            Err(Error::InvalidOutputName("bad name".into()))
        );
    }
}

#[test]
fn input_requests_report_invalid_edges_once_and_resume_at_siblings() {
    use nix_derivation::{InputDerivation, store_path::Error};
    let base = path();
    let mut branch = InputDerivation::default();
    branch.insert_output_chain(["nested", "out"]).unwrap();
    let mut input = InputDerivation::default()
        .with_dynamic_output("bad name", branch)
        .unwrap();
    input.insert_output_chain(["good", "dev"]).unwrap();
    let mut requests = input.requests(&base);
    assert_eq!(
        requests.next(),
        Some(Err(Error::InvalidOutputName("bad name".into())))
    );
    assert_eq!(
        requests.next().unwrap().unwrap().to_string(),
        format!("{base}^good^dev")
    );
    assert!(requests.next().is_none());
}
