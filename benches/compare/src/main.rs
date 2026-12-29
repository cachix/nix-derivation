#![forbid(unsafe_code)]

use nix_derivation::Derivation;
use rustix::time::{ClockId, clock_gettime};
use std::env;
use std::hint::black_box;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

#[path = "../../support/fixture.rs"]
mod fixture;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const RUNS: usize = 8;

// Both drivers report parse, warm serialization, then parse + first serialization.
type Times = [f64; 3];

struct Case {
    label: &'static str,
    name: &'static str,
    bytes: Vec<u8>,
    counts: [u32; 3],
}

fn cases() -> Result<Vec<Case>> {
    let upstream = |var: &str| -> Result<Vec<u8>> { Ok(std::fs::read(env::var(var)?)?) };
    let corpus = |file: &str| std::fs::read(format!("benches/corpus/{file}.drv"));
    Ok(vec![
        Case {
            label: "`hello.drv`",
            name: "hello-2.12.2",
            bytes: upstream("NIX_BENCH_HELLO")?,
            counts: [8000, 20000, 4000],
        },
        Case {
            label: "`firefox.drv`",
            name: "firefox-140.0.4",
            bytes: upstream("NIX_BENCH_FIREFOX")?,
            counts: [1000, 3000, 600],
        },
        Case {
            label: "Generated 64 KiB",
            name: "bench",
            bytes: fixture::fixture(65536),
            counts: [600, 1100, 400],
        },
        Case {
            label: "Structured attributes",
            name: "bench-structured-attrs",
            bytes: corpus("structured-attrs")?,
            counts: [1000, 2000, 600],
        },
        Case {
            label: "128 source paths",
            name: "bench-many-inputs",
            bytes: corpus("many-inputs")?,
            counts: [1200, 3000, 800],
        },
        Case {
            label: "Fixed output",
            name: "bench-fixed-output",
            bytes: corpus("fixed-output")?,
            counts: [7000, 10000, 4500],
        },
        Case {
            label: "Escaped strings",
            name: "bench-escapes",
            bytes: corpus("escapes")?,
            counts: [10000, 16000, 6000],
        },
        Case {
            label: "Dynamic derivation",
            name: "dyn-dep-derivation",
            bytes: corpus("dynamic-derivation")?,
            counts: [10000, 16000, 6000],
        },
    ])
}

impl Case {
    // A name alone requests canonical bytes. Supplying counts requests CPU durations.
    fn nix(&self, bytes: &[u8], counts: &[u32]) -> Result<Vec<u8>> {
        let mut child = Command::new(env::var("NIX_BENCH_DRIVER")?)
            .arg(self.name)
            .args(counts.iter().map(u32::to_string))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let written = child.stdin.take().unwrap().write_all(bytes);
        let output = child.wait_with_output()?;
        if !output.status.success() {
            return Err(format!("{}: Nix driver exited with {}", self.label, output.status).into());
        }
        written?;
        Ok(output.stdout)
    }

    fn verify(&self) -> Result<()> {
        let rust =
            |bytes| Derivation::from_aterm_bytes(bytes, self.name).map(|d| d.to_aterm_bytes());
        let canonical = rust(&self.bytes)?;
        if self.nix(&self.bytes, &[])? != canonical {
            return Err(format!("{}: Nix and Rust serialized different bytes", self.label).into());
        }
        if rust(&canonical)? != canonical || self.nix(&canonical, &[])? != canonical {
            return Err(
                format!("{}: canonical bytes changed on the second pass", self.label).into(),
            );
        }
        Ok(())
    }

    fn measure_nix(&self) -> Result<Times> {
        let output = self.nix(&self.bytes, &self.counts)?;
        let mut fields = std::str::from_utf8(&output)?.split_whitespace();
        let mut times = [0.0; 3];
        for (time, n) in times.iter_mut().zip(self.counts) {
            let ns: u64 = fields.next().ok_or("missing Nix timing")?.parse()?;
            *time = ns as f64 / f64::from(n) / 1000.0;
        }
        if fields.next().is_some() || times.contains(&0.0) {
            return Err("invalid Nix timings".into());
        }
        Ok(times)
    }

    fn measure_rust(&self) -> Times {
        let parse = || Derivation::from_aterm_bytes(black_box(&self.bytes), self.name).unwrap();
        let drv = parse();
        let [read, write, both] = self.counts;
        [
            measure(read, parse),
            measure(write, || black_box(&drv).to_aterm_bytes()),
            measure(both, || parse().to_aterm_bytes()),
        ]
    }
}

fn measure<T>(count: u32, op: impl Fn() -> T) -> f64 {
    let run = |n| {
        for _ in 0..n {
            black_box(op());
        }
    };
    run(100);
    let start = clock_gettime(ClockId::ProcessCPUTime);
    run(count);
    let elapsed = Duration::try_from(clock_gettime(ClockId::ProcessCPUTime) - start).unwrap();
    elapsed.as_secs_f64() * 1e6 / f64::from(count)
}

fn medians(samples: &[Times; RUNS]) -> Times {
    std::array::from_fn(|i| {
        let mut values = samples.map(|row| row[i]);
        values.sort_by(f64::total_cmp);
        (values[RUNS / 2 - 1] + values[RUNS / 2]) / 2.0
    })
}

fn main() -> Result<()> {
    let cases = cases()?;
    for case in &cases {
        case.verify()?;
    }
    eprintln!(
        "Verified {} canonical round trips with both libraries.",
        cases.len()
    );
    if env::args().nth(1).as_deref() == Some("--check") {
        return Ok(());
    }

    let mut results = Vec::new();
    let mut samples = b"derivation,run,library,parse_us,serialize_us,roundtrip_us\n".to_vec();
    for case in &cases {
        eprintln!("Timing {}...", case.label);
        let mut nix = [[0.0; 3]; RUNS];
        let mut rust = [[0.0; 3]; RUNS];
        for i in 0..RUNS {
            if i % 2 == 0 {
                nix[i] = case.measure_nix()?;
                rust[i] = case.measure_rust();
            } else {
                rust[i] = case.measure_rust();
                nix[i] = case.measure_nix()?;
            }
            for (library, [parse, write, both]) in [("nix", nix[i]), ("nix-derivation", rust[i])] {
                writeln!(
                    samples,
                    "{},{},{library},{parse},{write},{both}",
                    case.name,
                    i + 1
                )?;
            }
        }
        results.push((case, medians(&nix), medians(&rust)));
    }
    std::fs::write("target/compare/samples.csv", samples)?;

    let nix = env::var("NIX_BENCH_VERSION")?;
    let version = env::var("CRATE_BENCH_VERSION")?;
    println!("| Input | Bytes | Nix {nix} | `nix-derivation` {version} | Nix time / Rust time |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for (case, [_, _, n], [_, _, r]) in &results {
        println!(
            "| {} | {} | {n:.2} µs | {r:.2} µs | {:.2}× |",
            case.label,
            case.bytes.len(),
            n / r
        );
    }
    println!("\n| Input | Nix parse | Rust parse | Nix serialize | Rust serialize |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for (case, [np, ns, _], [rp, rs, _]) in results {
        println!(
            "| {} | {np:.2} µs | {rp:.2} µs | {ns:.2} µs | {rs:.2} µs |",
            case.label
        );
    }
    Ok(())
}

#[test]
fn each_operation_has_its_own_median() {
    let samples = std::array::from_fn(|i| {
        let x = [9., 7., 1., 3., 6., 4., 8., 2.][i];
        [x, 20. - x, 2. * x]
    });
    assert_eq!(medians(&samples), [5., 15., 10.]);
}
