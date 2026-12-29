use std::hint::black_box;
use std::time::{Duration, Instant};

use nix_derivation::Derivation;

struct Fixture {
    label: &'static str,
    name: &'static str,
    bytes: &'static [u8],
    hashable: bool,
}

fn fixture_bytes(bytes: &'static [u8]) -> &'static [u8] {
    bytes.strip_suffix(b"\n").unwrap_or(bytes)
}

fn fixtures() -> [Fixture; 5] {
    [
        Fixture {
            label: "structured attrs",
            name: "bench-structured-attrs",
            bytes: fixture_bytes(include_bytes!("corpus/structured-attrs.drv")),
            hashable: true,
        },
        Fixture {
            label: "many inputs (128)",
            name: "bench-many-inputs",
            bytes: fixture_bytes(include_bytes!("corpus/many-inputs.drv")),
            hashable: true,
        },
        Fixture {
            label: "fixed output",
            name: "bench-fixed-output",
            bytes: fixture_bytes(include_bytes!("corpus/fixed-output.drv")),
            hashable: true,
        },
        Fixture {
            label: "escaped strings",
            name: "bench-escapes",
            bytes: fixture_bytes(include_bytes!("corpus/escapes.drv")),
            hashable: true,
        },
        Fixture {
            label: "dynamic derivation",
            name: "dyn-dep-derivation",
            bytes: fixture_bytes(include_bytes!("corpus/dynamic-derivation.drv")),
            // Nix's characterization fixture intentionally has no outputs, so
            // it is parseable but not a semantically hashable build recipe.
            hashable: false,
        },
    ]
}

fn measure(mut operation: impl FnMut()) -> (f64, f64) {
    let warmup_deadline = Instant::now() + Duration::from_millis(250);
    while Instant::now() < warmup_deadline {
        operation();
    }

    let mut micros = Vec::with_capacity(7);
    for _ in 0..7 {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(300);
        let mut iterations = 0_u64;
        while Instant::now() < deadline {
            operation();
            iterations += 1;
        }
        micros.push(start.elapsed().as_secs_f64() * 1_000_000.0 / iterations as f64);
    }
    micros.sort_by(f64::total_cmp);
    let micros = micros[micros.len() / 2];
    (1_000_000.0 / micros, micros)
}

fn report(label: &str, bytes: usize, operation: impl FnMut()) {
    let (per_second, micros) = measure(operation);
    let mib_per_second = per_second * bytes as f64 / (1024.0 * 1024.0);
    println!("{label:<38} {per_second:>9.0}/s  {micros:>8.2} us  {mib_per_second:>8.1} MiB/s");
}

fn main() {
    for fixture in fixtures() {
        let derivation = Derivation::from_aterm_bytes(fixture.bytes, fixture.name).unwrap();
        let canonical = derivation.to_aterm_bytes();
        assert_eq!(canonical, fixture.bytes);
        let reparsed = Derivation::from_aterm_bytes(&canonical, fixture.name).unwrap();
        assert_eq!(reparsed.to_aterm_bytes(), canonical);
        if fixture.hashable {
            derivation.validate().unwrap();
        }

        let size = fixture.bytes.len();
        println!("\n{} ({size} bytes)", fixture.label);
        report(&format!("parse {}", fixture.label), size, || {
            black_box(
                Derivation::from_aterm_bytes(black_box(fixture.bytes), fixture.name).unwrap(),
            );
        });
        report(
            &format!("parse + first serialize {}", fixture.label),
            size,
            || {
                let derivation =
                    Derivation::from_aterm_bytes(black_box(fixture.bytes), fixture.name).unwrap();
                black_box(derivation.to_aterm_bytes());
            },
        );
        report(&format!("serialize (warm) {}", fixture.label), size, || {
            black_box(derivation.to_aterm_bytes());
        });
        if derivation.structured_attrs().is_some() {
            let json = derivation.to_json_bytes().unwrap();
            assert_eq!(Derivation::from_json_bytes(&json).unwrap(), derivation);
            report("parse structured JSON", json.len(), || {
                black_box(Derivation::from_json_bytes(black_box(&json)).unwrap());
            });
            report("write structured JSON", json.len(), || {
                black_box(derivation.to_json_bytes().unwrap());
            });
        }
        if !derivation.input_sources().is_empty() {
            report(&format!("drv path {}", fixture.label), size, || {
                black_box(derivation.drv_path().unwrap());
            });
        }
        if fixture.hashable {
            report(&format!("modulo hash {}", fixture.label), size, || {
                if derivation.is_fixed_output().unwrap() {
                    black_box(
                        derivation
                            .hash_input_derivation_modulo(|_| [0x42; 32])
                            .unwrap(),
                    );
                } else {
                    black_box(derivation.hash_output_path_modulo(|_| [0x42; 32]).unwrap());
                }
            });
        }
    }
    benchmark_inputs();
}

// Source paths exercise a different code path from input derivation identities.
fn benchmark_inputs() {
    use nix_derivation::{DerivationBuilder, InputDerivation, StorePath, store_path};

    let recipe = || {
        DerivationBuilder::new("bench-parent", "x86_64-linux", "/bin/sh")
            .input_addressed_output("out")
    };
    let mut regular = recipe();
    let mut dynamic = recipe().environment("payload", vec![b'x'; 64 * 1024]);
    let mut leaves = Vec::new();
    for i in 0..128 {
        let base = StorePath::from_parts([i; 20], "producer.drv").unwrap();
        regular = regular.input_derivation(base.clone(), InputDerivation::new(["out", "dev"]));
        let placeholder = store_path::downstream_placeholder(&base, ["generated", "out"]).unwrap();
        let tree = InputDerivation::default()
            .with_dynamic_output("generated", InputDerivation::new(["out"]))
            .unwrap();
        dynamic = dynamic.input_derivation(base, tree).argument(placeholder);
        leaves.push(StorePath::from_parts([i; 20], "leaf").unwrap());
    }
    let identity = |path: &StorePath| [path.digest()[0]; 32];
    let regular = regular.build_with_input_hashes(identity).unwrap();
    regular.validate_with_input_hashes(identity).unwrap();
    report(
        "modulo hash 128 input derivations",
        regular.to_aterm_bytes().len(),
        || {
            black_box(regular.hash_output_path_modulo(identity).unwrap());
        },
    );

    let dynamic = dynamic.build().unwrap();
    let resolve = || {
        dynamic
            .clone()
            .try_resolve_dynamic_inputs(|path| {
                Ok::<_, std::convert::Infallible>(
                    leaves[usize::from(path.base().digest()[0])].clone(),
                )
            })
            .unwrap()
    };
    let checked = resolve();
    assert_eq!(checked.input_sources().len(), leaves.len());
    assert!(checked.input_derivations().is_empty());
    assert_eq!(checked.arguments()[0], leaves[0].to_absolute_path());
    report(
        "clone + resolve 128 dynamic inputs",
        dynamic.to_aterm_bytes().len(),
        || {
            black_box(resolve());
        },
    );
}
