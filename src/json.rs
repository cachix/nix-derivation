//! Nix derivation JSON format version 4.

use std::collections::{BTreeMap, BTreeSet};
use std::io;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, value::RawValue};

use crate::{
    CAHash, ContentAddressMethod, Derivation, Error, HashAlgorithm, InputDerivation,
    MAX_DYNAMIC_INPUT_DEPTH, NixHash, Output, StoreDir, StorePath, StructuredAttrs,
};

/// The complete derivation JSON format version supported by Nix.
pub const VERSION: u64 = 4;

const MAX_JSON_NESTING: usize = MAX_DYNAMIC_INPUT_DEPTH * 2 + 32;

#[derive(Deserialize)]
struct WireVersion {
    version: u64,
}

#[derive(Deserialize)]
struct WireDerivation<'a> {
    version: u64,
    name: String,
    outputs: BTreeMap<String, BTreeMap<String, &'a RawValue>>,
    inputs: WireInputs,
    system: String,
    builder: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    #[serde(
        rename = "structuredAttrs",
        borrow,
        default,
        deserialize_with = "deserialize_present"
    )]
    structured_attrs: Option<&'a RawValue>,
}

fn deserialize_present<'de, D>(deserializer: D) -> Result<Option<&'de RawValue>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    <&RawValue>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct WireInputs {
    srcs: Vec<String>,
    drvs: BTreeMap<String, WireInput>,
}

#[derive(Deserialize)]
struct WireInput {
    outputs: Vec<String>,
    #[serde(rename = "dynamicOutputs")]
    dynamic_outputs: BTreeMap<String, WireInput>,
}

#[derive(Serialize)]
struct EncodedDerivation<'a> {
    args: &'a [String],
    builder: &'a str,
    env: BTreeMap<&'a str, &'a str>,
    inputs: EncodedInputs<'a>,
    name: &'a str,
    outputs: BTreeMap<&'a str, Value>,
    #[serde(rename = "structuredAttrs", skip_serializing_if = "Option::is_none")]
    structured_attrs: Option<&'a RawValue>,
    system: &'a str,
    version: u64,
}

#[derive(Serialize)]
struct EncodedInputs<'a> {
    drvs: BTreeMap<String, EncodedInput<'a>>,
    srcs: Vec<String>,
}

#[derive(Serialize)]
struct EncodedInput<'a> {
    #[serde(rename = "dynamicOutputs")]
    dynamic_outputs: BTreeMap<&'a str, EncodedInput<'a>>,
    outputs: &'a BTreeSet<String>,
}

/// Parse complete derivation JSON version 4 in the default `/nix/store`.
pub fn from_slice(bytes: &[u8]) -> Result<Derivation, Error> {
    from_slice_in(bytes, StoreDir::default())
}

/// Parse complete derivation JSON version 4 in a configured logical store.
pub fn from_slice_in(bytes: &[u8], store_dir: StoreDir) -> Result<Derivation, Error> {
    check_nesting(bytes)?;

    // Decode the version independently so another format's shape cannot hide
    // the more useful unsupported-version error behind a v4 field error.
    let mut version_deserializer = serde_json::Deserializer::from_slice(bytes);
    version_deserializer.disable_recursion_limit();
    let version = WireVersion::deserialize(&mut version_deserializer)
        .map_err(|error| Error::Json(error.to_string()))?;
    version_deserializer
        .end()
        .map_err(|error| Error::Json(error.to_string()))?;
    if version.version != VERSION {
        return Err(Error::UnsupportedJsonVersion {
            found: version.version,
            expected: VERSION,
        });
    }

    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    deserializer.disable_recursion_limit();
    let wire = WireDerivation::deserialize(&mut deserializer)
        .map_err(|error| Error::Json(error.to_string()))?;
    deserializer
        .end()
        .map_err(|error| Error::Json(error.to_string()))?;
    from_wire(wire, store_dir)
}

fn check_nesting(bytes: &[u8]) -> Result<(), Error> {
    let mut depth = 0_usize;
    let mut in_string = false;
    let mut escaped = false;
    for &byte in bytes {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_JSON_NESTING {
                    return Err(Error::Json(format!(
                        "JSON nesting exceeds {MAX_JSON_NESTING} levels"
                    )));
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    Ok(())
}

fn from_wire(wire: WireDerivation, store_dir: StoreDir) -> Result<Derivation, Error> {
    if wire.version != VERSION {
        return Err(Error::UnsupportedJsonVersion {
            found: wire.version,
            expected: VERSION,
        });
    }
    let aterm_size_hint = bytes_size_hint(&wire);

    let outputs = wire
        .outputs
        .into_iter()
        .map(|(name, output)| Ok((name, parse_output(&output)?)))
        .collect::<Result<_, Error>>()?;
    let input_sources = wire
        .inputs
        .srcs
        .into_iter()
        .map(|path| parse_store_path(&path))
        .collect::<Result<_, Error>>()?;
    let input_derivations = wire
        .inputs
        .drvs
        .into_iter()
        .map(|(path, input)| Ok((parse_store_path(&path)?, parse_input(input, 0)?)))
        .collect::<Result<_, Error>>()?;
    let structured_attrs = wire
        .structured_attrs
        .map(|value| StructuredAttrs::from_json_bytes(value.get().as_bytes()))
        .transpose()?;

    let derivation = Derivation {
        store_dir,
        name: wire.name,
        outputs,
        input_derivations,
        input_sources,
        system: wire.system,
        builder: wire.builder,
        arguments: wire.args,
        environment: wire
            .env
            .into_iter()
            .map(|(key, value)| (key, value.into_bytes()))
            .collect(),
        structured_attrs,
        aterm_size_hint,
    }
    .finish_parse()?;
    // ATerm extracts this key during parsing. JSON has a separate field.
    if derivation.environment.contains_key("__json") {
        return Err(Error::InvalidDerivation(
            "use structuredAttrs for __json".into(),
        ));
    }
    Ok(derivation)
}

fn bytes_size_hint(wire: &WireDerivation) -> usize {
    256 + wire.name.len()
        + wire.system.len()
        + wire.builder.len()
        + wire.structured_attrs.map_or(0, |raw| raw.get().len())
        + wire.args.iter().map(String::len).sum::<usize>()
        + wire
            .env
            .iter()
            .map(|(key, value)| key.len() + value.len())
            .sum::<usize>()
}

fn parse_store_path(path: &str) -> Result<StorePath, Error> {
    Ok(StorePath::from_basename(path.as_bytes())?)
}

fn parse_input(wire: WireInput, depth: usize) -> Result<InputDerivation, Error> {
    if depth > MAX_DYNAMIC_INPUT_DEPTH {
        return Err(Error::InvalidDerivation(format!(
            "dynamic input derivation nesting exceeds {MAX_DYNAMIC_INPUT_DEPTH} levels"
        )));
    }
    let mut input = InputDerivation::new(wire.outputs);
    for (name, child) in wire.dynamic_outputs {
        // Depth is checked on descent, so avoid walking every completed subtree.
        input
            .dynamic_outputs
            .insert(name, parse_input(child, depth + 1)?);
    }
    Ok(input)
}

fn parse_output(object: &BTreeMap<String, &RawValue>) -> Result<Output, Error> {
    let has = |keys: &[&str]| {
        object.len() == keys.len() && keys.iter().all(|key| object.contains_key(*key))
    };

    if has(&["path"]) {
        return Ok(Output::InputAddressed {
            path: parse_store_path(&string_field(object, "path")?)?,
        });
    }
    if has(&["hash", "method"]) {
        let method: ContentAddressMethod = string_field(object, "method")?.parse()?;
        let hash = NixHash::parse_sri(&string_field(object, "hash")?)?;
        return Ok(Output::Fixed {
            ca: CAHash::from_parts(method, hash.algorithm(), hash.digest_as_bytes())?,
        });
    }
    if has(&["hashAlgo", "method"]) {
        return Ok(Output::Floating {
            method: string_field(object, "method")?.parse()?,
            hash_algorithm: string_field(object, "hashAlgo")?.parse()?,
        });
    }
    if object.is_empty() {
        return Ok(Output::Deferred);
    }
    if has(&["hashAlgo", "impure", "method"]) {
        return Ok(Output::Impure {
            method: string_field(object, "method")?.parse()?,
            hash_algorithm: string_field(object, "hashAlgo")?.parse()?,
        });
    }

    Err(Error::Json("invalid JSON for derivation output".to_owned()))
}

fn string_field(object: &BTreeMap<String, &RawValue>, key: &str) -> Result<String, Error> {
    serde_json::from_str(object[key].get())
        .map_err(|_| Error::Json(format!("derivation output field {key:?} must be a string")))
}

/// Convert a derivation to Nix's JSON version 4 value tree.
pub fn to_value(derivation: &Derivation) -> Result<Value, Error> {
    let wire = encoded(derivation, None)?;
    // RawValue's private Serde markers are also valid attribute names.
    // Keep the original value tree when the caller requests a tree.
    let mut value = serde_json::to_value(wire).map_err(|error| Error::Json(error.to_string()))?;
    if let Some(attrs) = &derivation.structured_attrs {
        value["structuredAttrs"] = Value::Object(attrs.object().clone());
    }
    Ok(value)
}

/// Serialize a derivation as compact Nix JSON version 4.
pub fn to_vec(derivation: &Derivation) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(&encoded(derivation, encoded_attrs(derivation)?)?)
        .map_err(|error| Error::Json(error.to_string()))
}

/// Stream a derivation as compact Nix JSON version 4.
pub fn write<W: io::Write + ?Sized>(derivation: &Derivation, writer: &mut W) -> Result<(), Error> {
    serde_json::to_writer(writer, &encoded(derivation, encoded_attrs(derivation)?)?)
        .map_err(|error| Error::Json(error.to_string()))
}

fn encoded_attrs(derivation: &Derivation) -> Result<Option<&RawValue>, Error> {
    derivation
        .structured_attrs
        .as_ref()
        .map(|attrs| {
            serde_json::from_slice::<&RawValue>(attrs.canonical_json())
                .map_err(|error| Error::Json(error.to_string()))
        })
        .transpose()
}

fn encoded<'a>(
    derivation: &'a Derivation,
    structured_attrs: Option<&'a RawValue>,
) -> Result<EncodedDerivation<'a>, Error> {
    let env = derivation
        .environment
        .iter()
        .map(|(key, value)| {
            std::str::from_utf8(value)
                .map(|value| (key.as_str(), value))
                .map_err(|_| Error::InvalidUtf8 {
                    field: "environment value in derivation JSON",
                })
        })
        .collect::<Result<_, Error>>()?;
    let outputs = derivation
        .outputs
        .iter()
        .map(|(name, output)| Ok((name.as_str(), encode_output(output))))
        .collect::<Result<_, Error>>()?;
    Ok(EncodedDerivation {
        args: &derivation.arguments,
        builder: &derivation.builder,
        env,
        inputs: EncodedInputs {
            drvs: derivation
                .input_derivations
                .iter()
                .map(|(path, input)| (path.to_basename(), encode_input(input)))
                .collect(),
            srcs: derivation
                .input_sources
                .iter()
                .map(StorePath::to_basename)
                .collect(),
        },
        name: &derivation.name,
        outputs,
        structured_attrs,
        system: &derivation.system,
        version: VERSION,
    })
}

fn encode_input(input: &InputDerivation) -> EncodedInput<'_> {
    EncodedInput {
        dynamic_outputs: input
            .dynamic_outputs()
            .iter()
            .map(|(name, input)| (name.as_str(), encode_input(input)))
            .collect(),
        outputs: input.outputs(),
    }
}

fn encode_output(output: &Output) -> Value {
    let mut object = Map::new();
    match output {
        Output::InputAddressed { path } => {
            object.insert("path".to_owned(), Value::String(path.to_basename()));
        }
        Output::Fixed { ca } => {
            object.insert("method".to_owned(), Value::String(ca.method().to_string()));
            object.insert("hash".to_owned(), Value::String(ca.hash().to_sri_string()));
        }
        Output::Floating {
            method,
            hash_algorithm,
        } => {
            encode_method_algorithm(&mut object, *method, *hash_algorithm);
        }
        Output::Deferred => {}
        Output::Impure {
            method,
            hash_algorithm,
        } => {
            encode_method_algorithm(&mut object, *method, *hash_algorithm);
            object.insert("impure".to_owned(), Value::Bool(true));
        }
    }
    Value::Object(object)
}

fn encode_method_algorithm(
    object: &mut Map<String, Value>,
    method: ContentAddressMethod,
    algorithm: HashAlgorithm,
) {
    object.insert("method".to_owned(), Value::String(method.to_string()));
    object.insert("hashAlgo".to_owned(), Value::String(algorithm.to_string()));
}
