//! Validated structured attributes and builder-file materialization.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::sync::{Arc, OnceLock};

use crate::rewrite::Rewrites;
use serde::de::{
    Deserialize, DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use serde_json::{Map, Number, Value};

use crate::{Error, StoreDir, StorePath, store_path};

/// Validated structured attributes extracted from a derivation's `__json`
/// transport entry.
///
/// The original JSON bytes are retained for inspection. Parsing validates the
/// complete value without materializing it; the typed value tree is built and
/// recursively sorted on first use.
#[derive(Debug, Clone)]
pub struct StructuredAttrs(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    raw: Vec<u8>,
    object: OnceLock<Map<String, Value>>,
    canonical: OnceLock<Vec<u8>>,
}

impl StructuredAttrs {
    /// Validate and retain a structured-attribute JSON object.
    pub fn from_json_bytes(json: impl Into<Vec<u8>>) -> Result<Self, Error> {
        Self::parse(json.into())
    }

    pub(super) fn parse(raw: Vec<u8>) -> Result<Self, Error> {
        read_object::<false>(&raw)?;
        Ok(Self(Arc::new(Inner {
            raw,
            object: OnceLock::new(),
            canonical: OnceLock::new(),
        })))
    }

    /// JSON bytes exactly as they appeared in the parsed derivation.
    #[must_use]
    pub fn raw_json(&self) -> &[u8] {
        &self.0.raw
    }

    /// Look up a top-level structured attribute without reparsing the JSON on
    /// subsequent calls.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.object().get(key)
    }

    /// Read the roots requested by structured `exportReferencesGraph`.
    ///
    /// Call after resolving dynamic inputs. Each graph accepts a store path
    /// or nested arrays of paths. Subpaths select their containing store object.
    /// Missing and non-object declarations request no graphs, as in Nix.
    /// The caller checks input closure membership and supplies the expanded
    /// graphs to [`crate::Derivation::structured_attrs_files_with_reference_graphs`].
    pub fn export_references_graph(
        &self,
        store_dir: &StoreDir,
    ) -> Result<BTreeMap<String, BTreeSet<StorePath>>, Error> {
        let mut graphs = BTreeMap::new();
        for (key, value) in reference_graph_entries(self.object()) {
            let mut roots = BTreeSet::new();
            let mut pending = vec![value];
            while let Some(value) = pending.pop() {
                match value {
                    Value::String(path) => {
                        roots.insert(store_dir.parse_path_root(path.as_bytes())?);
                    }
                    Value::Array(values) => pending.extend(values.iter().rev()),
                    _ => {
                        return Err(Error::StructuredAttrs(format!(
                            "exportReferencesGraph entry {key:?} must contain paths or arrays of paths"
                        )));
                    }
                }
            }
            graphs.insert(key.clone(), roots);
        }
        Ok(graphs)
    }

    /// Iterate over top-level attributes in canonical key order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &Value)> {
        self.object()
            .iter()
            .map(|(key, value)| (key.as_str(), value))
    }

    #[must_use]
    /// Return the number of top-level attributes.
    pub fn len(&self) -> usize {
        self.object().len()
    }

    #[must_use]
    /// Whether the structured-attribute object has no entries.
    pub fn is_empty(&self) -> bool {
        self.object().is_empty()
    }

    /// Canonical compact JSON with recursively sorted object keys.
    #[must_use]
    pub fn canonical_json(&self) -> &[u8] {
        self.0
            .canonical
            .get_or_init(|| canonical_object(self.object()))
    }

    pub(crate) fn object(&self) -> &Map<String, Value> {
        self.0.object.get_or_init(|| {
            read_object::<true>(self.raw_json())
                .expect("validated by the same JSON visitor during construction")
        })
    }

    pub(crate) fn rewritten(&self, replacements: &Rewrites) -> Result<Self, Error> {
        // Rewrite decoded strings, including keys, before JSON escaping. A
        // custom store directory may contain quotes or backslashes.
        let mut bytes = Vec::with_capacity(self.raw_json().len());
        write_json_object(self.object(), Some(replacements), &mut bytes);
        Self::parse(bytes)
    }
}

impl PartialEq for StructuredAttrs {
    fn eq(&self, other: &Self) -> bool {
        self.canonical_json() == other.canonical_json()
    }
}

impl Eq for StructuredAttrs {}

/// Files Nix exposes to builders for a structured-attribute derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuredAttrsFiles {
    /// Contents of `.attrs.json`.
    pub json: Vec<u8>,
    /// Contents of `.attrs.sh`.
    pub shell: Vec<u8>,
}

impl StructuredAttrsFiles {
    /// Filename Nix uses for canonical structured JSON.
    pub const JSON_FILE_NAME: &'static str = ".attrs.json";
    /// Filename Nix uses for shell declarations.
    pub const SHELL_FILE_NAME: &'static str = ".attrs.sh";
}

pub(super) fn files(
    attrs: &StructuredAttrs,
    store_dir: &StoreDir,
    output_paths: &BTreeMap<String, StorePath>,
    reference_graphs: &BTreeMap<String, Value>,
) -> Result<StructuredAttrsFiles, Error> {
    let object = attrs.object();
    let requested: Vec<_> = reference_graph_entries(object)
        .map(|(key, _)| key.as_str())
        .collect();
    if !requested
        .iter()
        .copied()
        .eq(reference_graphs.keys().map(String::as_str))
    {
        if reference_graphs.is_empty() {
            return Err(Error::StructuredAttrs(
                "exportReferencesGraph requires store metadata and cannot be generated here"
                    .to_owned(),
            ));
        }
        return Err(Error::StructuredAttrs(format!(
            "reference graphs were supplied for {:?}, but exportReferencesGraph names {requested:?}",
            reference_graphs.keys().collect::<Vec<_>>()
        )));
    }

    // Nix sets each graph as a top-level attribute, replacing any attribute
    // of the same name.
    let object = if reference_graphs.is_empty() {
        Cow::Borrowed(object)
    } else {
        let mut object = object.clone();
        for (key, graph) in reference_graphs {
            let mut graph = graph.clone();
            sort_value(&mut graph);
            object.insert(key.clone(), graph);
        }
        object.sort_keys();
        Cow::Owned(object)
    };
    let object = object.as_ref();

    if output_paths.is_empty() {
        return Err(Error::StructuredAttrs(
            "structured attributes require at least one concrete output path".to_owned(),
        ));
    }

    let replacements = OutputReplacements::new(store_dir, output_paths)?;
    let mut json = Vec::new();
    write_attrs_json(object, &replacements, &mut json);
    Ok(StructuredAttrsFiles {
        json,
        shell: write_attrs_shell(object, &replacements).into_bytes(),
    })
}

fn reference_graph_entries(object: &Map<String, Value>) -> impl Iterator<Item = (&String, &Value)> {
    object
        .get("exportReferencesGraph")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
}

struct OutputReplacements<'a> {
    entries: Vec<(&'a str, String)>,
    paths: Rewrites,
}

impl<'a> OutputReplacements<'a> {
    fn new(
        store_dir: &StoreDir,
        output_paths: &'a BTreeMap<String, StorePath>,
    ) -> Result<Self, Error> {
        let mut paths = Rewrites::default();
        let mut entries = Vec::with_capacity(output_paths.len());
        for (name, path) in output_paths {
            let placeholder = store_path::hash_placeholder(name);
            paths.insert(placeholder.clone(), path.to_absolute_path_in(store_dir))?;
            entries.push((name.as_str(), placeholder));
        }
        Ok(Self { entries, paths })
    }

    fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries
            .iter()
            .map(|(name, key)| (*name, self.paths[key].as_str()))
    }
}

// serde_json::Value normally interprets certain object keys as private Serde
// markers (notably when raw_value is enabled). Attribute keys are always data.
// Use the same visitor for validation and lazy materialization.
fn read_object<const BUILD: bool>(encoded: &[u8]) -> Result<Map<String, Value>, Error> {
    use serde::Deserializer as _;
    let mut deserializer = serde_json::Deserializer::from_slice(encoded);
    let value = deserializer
        .deserialize_map(ReadValue::<BUILD>)
        .and_then(|value| deserializer.end().map(|()| value))
        .map_err(|error| Error::StructuredAttrs(error.to_string()))?;
    match value {
        Value::Object(object) => Ok(object),
        _ => Err(Error::StructuredAttrs("expected a JSON object".into())),
    }
}

#[derive(Clone, Copy)]
struct ReadValue<const BUILD: bool>;

impl<'de, const BUILD: bool> DeserializeSeed<'de> for ReadValue<BUILD> {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de, const BUILD: bool> Visitor<'de> for ReadValue<BUILD> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(value.into())
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(if BUILD {
            Value::String(value.to_owned())
        } else {
            Value::Null
        })
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(self)? {
            if BUILD {
                values.push(value);
            }
        }
        Ok(Value::Array(values))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut values = Map::new();
        while let Some(key) = map.next_key_seed(ReadKey::<BUILD>)? {
            let Key::Member(name) = key else {
                // A downstream crate can enable serde_json/arbitrary_precision.
                // Apply the same finite f64 conversion as the ordinary parser.
                let raw: String = map.next_value()?;
                let number = raw
                    .parse::<f64>()
                    .ok()
                    .and_then(Number::from_f64)
                    .ok_or_else(|| A::Error::custom("number out of range"))?;
                return Ok(Value::Number(number));
            };
            let value = map.next_value_seed(self)?;
            if BUILD {
                values.insert(name, value);
            }
        }
        if BUILD {
            values.sort_keys();
        }
        Ok(Value::Object(values))
    }
}

// With arbitrary_precision, serde_json delivers a decimal as a synthetic
// one-entry map. A real JSON key goes through the newtype visitor even when
// its spelling happens to match the synthetic key.
enum Key {
    Member(String),
    Number,
}

struct ReadKey<const BUILD: bool>;

impl<'de, const BUILD: bool> DeserializeSeed<'de> for ReadKey<BUILD> {
    type Value = Key;

    fn deserialize<D: serde::Deserializer<'de>>(self, de: D) -> Result<Key, D::Error> {
        de.deserialize_newtype_struct("AttributeKey", self)
    }
}

impl<'de, const BUILD: bool> Visitor<'de> for ReadKey<BUILD> {
    type Value = Key;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON object key")
    }

    fn visit_newtype_struct<D: serde::Deserializer<'de>>(self, de: D) -> Result<Key, D::Error> {
        if BUILD {
            String::deserialize(de).map(Key::Member)
        } else {
            IgnoredAny::deserialize(de)?;
            Ok(Key::Member(String::new()))
        }
    }

    fn visit_str<E: serde::de::Error>(self, key: &str) -> Result<Key, E> {
        match key {
            "$serde_json::private::Number" => Ok(Key::Number),
            _ => Err(E::custom("unexpected synthetic JSON key")),
        }
    }
}

fn sort_value(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(sort_value),
        Value::Object(object) => {
            for value in object.values_mut() {
                sort_value(value);
            }
            object.sort_keys();
        }
        _ => {}
    }
}

fn canonical_object(object: &Map<String, Value>) -> Vec<u8> {
    let mut output = Vec::new();
    write_json_object(object, None, &mut output);
    output
}

fn write_attrs_json(
    object: &Map<String, Value>,
    replacements: &OutputReplacements<'_>,
    output: &mut Vec<u8>,
) {
    output.push(b'{');
    let mut first = true;
    let mut wrote_outputs = false;

    for (key, value) in object {
        if !wrote_outputs && key.as_str() >= "outputs" {
            write_outputs_json(replacements, &mut first, output);
            wrote_outputs = true;
        }
        if key == "outputs" {
            continue;
        }
        write_json_entry(key, value, Some(&replacements.paths), &mut first, output);
    }
    if !wrote_outputs {
        write_outputs_json(replacements, &mut first, output);
    }
    output.push(b'}');
}

fn write_outputs_json(
    replacements: &OutputReplacements<'_>,
    first: &mut bool,
    output: &mut Vec<u8>,
) {
    write_json_separator(first, output);
    write_json_string("outputs", None, output);
    output.extend_from_slice(b":{");
    for (index, (name, path)) in replacements.iter().enumerate() {
        if index != 0 {
            output.push(b',');
        }
        write_json_string(name, None, output);
        output.push(b':');
        write_json_string(path, None, output);
    }
    output.push(b'}');
}

fn write_json_entry(
    key: &str,
    value: &Value,
    replacements: Option<&Rewrites>,
    first: &mut bool,
    output: &mut Vec<u8>,
) {
    write_json_separator(first, output);
    write_json_string(key, replacements, output);
    output.push(b':');
    write_json_value(value, replacements, output);
}

fn write_json_separator(first: &mut bool, output: &mut Vec<u8>) {
    if *first {
        *first = false;
    } else {
        output.push(b',');
    }
}

fn write_json_value(value: &Value, replacements: Option<&Rewrites>, output: &mut Vec<u8>) {
    match value {
        Value::Null => output.extend_from_slice(b"null"),
        Value::Bool(true) => output.extend_from_slice(b"true"),
        Value::Bool(false) => output.extend_from_slice(b"false"),
        Value::Number(number) => output.extend_from_slice(nix_number(number).as_bytes()),
        Value::String(value) => write_json_string(value, replacements, output),
        Value::Array(values) => {
            output.push(b'[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(b',');
                }
                write_json_value(value, replacements, output);
            }
            output.push(b']');
        }
        Value::Object(values) => write_json_object(values, replacements, output),
    }
}

fn write_json_object(
    values: &Map<String, Value>,
    replacements: Option<&Rewrites>,
    output: &mut Vec<u8>,
) {
    // StructuredAttrs recursively sorts every materialized object, so
    // iteration is canonical even if serde_json's preserve_order feature is
    // enabled elsewhere in the dependency graph.
    output.push(b'{');
    let mut first = true;
    for (key, value) in values {
        write_json_entry(key, value, replacements, &mut first, output);
    }
    output.push(b'}');
}

fn write_json_string(value: &str, replacements: Option<&Rewrites>, output: &mut Vec<u8>) {
    let value = replacements.map_or_else(|| Cow::Borrowed(value), |items| items.rewrite(value));
    serde_json::to_writer(output, value.as_ref())
        .expect("serializing a parsed JSON string cannot fail");
}

fn nix_number(number: &Number) -> String {
    if number.is_i64() || number.is_u64() {
        return number.to_string();
    }

    // serde_json and Nix both select the shortest round-tripping decimal
    // digits for an f64, but nlohmann/json applies printf-like presentation:
    // fixed notation in [1e-4, 1e15), otherwise a signed, two-digit exponent.
    let encoded = number.to_string();
    let (sign, unsigned) = encoded
        .strip_prefix('-')
        .map_or(("", encoded.as_str()), |value| ("-", value));
    if unsigned == "0.0" {
        return encoded;
    }

    let (mantissa, explicit_exponent) =
        unsigned
            .split_once(['e', 'E'])
            .map_or((unsigned, 0), |(mantissa, exponent)| {
                (
                    mantissa,
                    exponent
                        .parse::<i32>()
                        .expect("serde_json emits a valid decimal exponent"),
                )
            });
    let fractional_digits = mantissa
        .split_once('.')
        .map_or(0, |(_, fraction)| fraction.len()) as i32;
    let mut digits = mantissa.replace('.', "");
    let first_nonzero = digits
        .bytes()
        .position(|byte| byte != b'0')
        .expect("nonzero JSON float has a nonzero digit");
    digits.drain(..first_nonzero);
    let mut decimal_exponent = explicit_exponent - fractional_digits;
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
        decimal_exponent += 1;
    }

    let digit_count = i32::try_from(digits.len()).expect("f64 has at most 17 decimal digits");
    let decimal_point = digit_count + decimal_exponent;
    let mut formatted = String::with_capacity(encoded.len() + 4);
    formatted.push_str(sign);

    if digit_count <= decimal_point && decimal_point <= 15 {
        formatted.push_str(&digits);
        formatted.extend(std::iter::repeat_n(
            '0',
            usize::try_from(decimal_point - digit_count).expect("nonnegative zero count"),
        ));
        formatted.push_str(".0");
    } else if 0 < decimal_point && decimal_point <= 15 {
        let split = usize::try_from(decimal_point).expect("positive decimal point");
        formatted.push_str(&digits[..split]);
        formatted.push('.');
        formatted.push_str(&digits[split..]);
    } else if -4 < decimal_point && decimal_point <= 0 {
        formatted.push_str("0.");
        formatted.extend(std::iter::repeat_n(
            '0',
            usize::try_from(-decimal_point).expect("nonnegative zero count"),
        ));
        formatted.push_str(&digits);
    } else {
        formatted.push(digits.as_bytes()[0] as char);
        if digits.len() > 1 {
            formatted.push('.');
            formatted.push_str(&digits[1..]);
        }
        let exponent = decimal_point - 1;
        formatted.push('e');
        formatted.push(if exponent < 0 { '-' } else { '+' });
        let magnitude = exponent.unsigned_abs();
        if magnitude < 10 {
            formatted.push('0');
        }
        formatted.push_str(&magnitude.to_string());
    }
    formatted
}

fn write_attrs_shell(object: &Map<String, Value>, replacements: &OutputReplacements<'_>) -> String {
    let mut shell = String::new();
    let mut wrote_outputs = false;

    for (key, value) in object {
        if !wrote_outputs && key.as_str() >= "outputs" {
            write_outputs_shell(replacements, &mut shell);
            wrote_outputs = true;
        }
        if key == "outputs" {
            continue;
        }
        write_shell_entry(key, value, &replacements.paths, &mut shell);
    }
    if !wrote_outputs {
        write_outputs_shell(replacements, &mut shell);
    }
    shell
}

fn write_outputs_shell(replacements: &OutputReplacements<'_>, shell: &mut String) {
    shell.push_str("declare -A outputs=(");
    for (name, path) in replacements.iter() {
        shell.push('[');
        write_shell_quote(name, None, shell);
        shell.push_str("]=");
        write_shell_quote(path, None, shell);
        shell.push(' ');
    }
    shell.push_str(")\n");
}

fn write_shell_entry(key: &str, value: &Value, replacements: &Rewrites, shell: &mut String) {
    if !is_shell_variable(key) {
        return;
    }
    if is_simple(value) {
        shell.push_str("declare ");
        shell.push_str(key);
        shell.push('=');
        write_simple(value, replacements, shell);
        shell.push('\n');
    } else if let Value::Array(values) = value {
        if !values.iter().all(is_simple) {
            return;
        }
        shell.push_str("declare -a ");
        shell.push_str(key);
        shell.push_str("=(");
        for value in values {
            write_simple(value, replacements, shell);
            shell.push(' ');
        }
        shell.push_str(")\n");
    } else if let Value::Object(values) = value {
        if !values.values().all(is_simple) {
            return;
        }
        shell.push_str("declare -A ");
        shell.push_str(key);
        shell.push_str("=(");
        for (inner_key, value) in values {
            shell.push('[');
            write_shell_quote(inner_key, Some(replacements), shell);
            shell.push_str("]=");
            write_simple(value, replacements, shell);
            shell.push(' ');
        }
        shell.push_str(")\n");
    }
}

fn is_simple(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => true,
        Value::Number(number) => integral_number(number).is_some(),
        Value::Array(_) | Value::Object(_) => false,
    }
}

fn write_simple(value: &Value, replacements: &Rewrites, output: &mut String) {
    match value {
        Value::Null => output.push_str("''"),
        Value::Bool(true) => output.push('1'),
        Value::Bool(false) => {}
        Value::String(value) => write_shell_quote(value, Some(replacements), output),
        Value::Number(number) => match integral_number(number)
            .expect("write_simple is called only for simple values")
        {
            IntegralNumber::I64(value) => write!(output, "{value}").expect("writing to a String"),
            IntegralNumber::U64(value) => write!(output, "{value}").expect("writing to a String"),
            IntegralNumber::Float(value) => {
                write!(output, "{value:.0}").expect("writing to a String");
            }
        },
        Value::Array(_) | Value::Object(_) => unreachable!("nested values are not simple"),
    }
}

enum IntegralNumber {
    I64(i64),
    U64(u64),
    Float(f64),
}

fn integral_number(number: &Number) -> Option<IntegralNumber> {
    if let Some(value) = number.as_i64() {
        Some(IntegralNumber::I64(value))
    } else if let Some(value) = number.as_u64() {
        Some(IntegralNumber::U64(value))
    } else {
        let value = number.as_f64()?;
        (value.is_finite() && value.fract() == 0.0).then_some(IntegralNumber::Float(value))
    }
}

fn write_shell_quote(value: &str, replacements: Option<&Rewrites>, output: &mut String) {
    let value = replacements.map_or_else(|| Cow::Borrowed(value), |items| items.rewrite(value));
    output.push('\'');
    for character in value.chars() {
        if character == '\'' {
            output.push_str("'\\''");
        } else {
            output.push(character);
        }
    }
    output.push('\'');
}

fn is_shell_variable(value: &str) -> bool {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}
