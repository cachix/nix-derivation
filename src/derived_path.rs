//! Nix derived-path expressions.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use crate::store_path::{self, StoreDir, StorePath};
use crate::{InputDerivation, MAX_DYNAMIC_INPUT_DEPTH};
use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use thiserror::Error;

/// A validated name for a single output. Wildcards and separators are excluded.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct OutputName(String);

impl OutputName {
    /// Check the same rules as for builder output declarations.
    pub fn new(name: impl Into<String>) -> Result<Self, store_path::Error> {
        let name = name.into();
        store_path::validate_output_name(&name)?;
        Ok(Self(name))
    }

    /// Borrow the validated name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for OutputName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl std::borrow::Borrow<str> for OutputName {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl From<OutputName> for String {
    fn from(name: OutputName) -> Self {
        name.0
    }
}

impl FromStr for OutputName {
    type Err = store_path::Error;
    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::new(name)
    }
}

impl fmt::Display for OutputName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A nonempty, deduplicated set of output names.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct NamedOutputs(BTreeSet<OutputName>);

impl NamedOutputs {
    /// Borrow the names in canonical order.
    #[must_use]
    pub fn names(&self) -> &BTreeSet<OutputName> {
        &self.0
    }
}

/// The wildcard or a nonempty set of named outputs in a [`DerivedPath`].
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum OutputSelection {
    /// Every output, written as `*`.
    All,
    /// Explicit names in canonical order. Construct via [`Self::named`].
    Named(NamedOutputs),
}

impl OutputSelection {
    /// Validate and deduplicate output names. An empty list is an error.
    pub fn named(
        names: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, store_path::Error> {
        let names = names
            .into_iter()
            .map(OutputName::new)
            .collect::<Result<BTreeSet<_>, _>>()?;
        if names.is_empty() {
            return Err(store_path::Error::EmptyOutputSelection);
        }
        Ok(Self::Named(NamedOutputs(names)))
    }
}

impl FromStr for OutputSelection {
    type Err = store_path::Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text == "*" {
            Ok(Self::All)
        } else {
            Self::named(text.split(','))
        }
    }
}

impl fmt::Display for OutputSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::All => f.write_str("*"),
            Self::Named(names) => {
                for (i, name) in names.names().iter().enumerate() {
                    if i != 0 {
                        f.write_str(",")?;
                    }
                    f.write_str(name.as_str())?;
                }
                Ok(())
            }
        }
    }
}

impl Serialize for OutputSelection {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::All => ["*"].serialize(serializer),
            Self::Named(names) => names.names().serialize(serializer),
        }
    }
}

/// The key identifying one named output of a derivation.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DrvOutput {
    drv_path: StorePath,
    output_name: OutputName,
}

impl DrvOutput {
    /// Construct an identifier for a named output of a `.drv` file.
    pub fn new(
        drv_path: StorePath,
        output_name: impl Into<String>,
    ) -> Result<Self, DrvOutputParseError> {
        if !drv_path.is_derivation() {
            return Err(DrvOutputParseError::InvalidDerivationPath {
                message: "expected a .drv file".into(),
            });
        }
        let output_name =
            OutputName::new(output_name).map_err(DrvOutputParseError::InvalidOutputName)?;
        Ok(Self {
            drv_path,
            output_name,
        })
    }

    /// Parse Nix's basename form, `<store-path-basename>^<output-name>`.
    pub fn parse(input: &str) -> Result<Self, DrvOutputParseError> {
        let (drv_path, output_name) = split_drv_output(input)?;
        let drv_path = StorePath::from_basename(drv_path.as_bytes()).map_err(|error| {
            DrvOutputParseError::InvalidDerivationPath {
                message: error.to_string(),
            }
        })?;
        Self::new(drv_path, output_name)
    }

    /// Parse Nix's store-aware absolute form, `<store-path>^<output-name>`.
    pub fn parse_in(store_dir: &StoreDir, input: &str) -> Result<Self, DrvOutputParseError> {
        let (drv_path, output_name) = split_drv_output(input)?;
        let drv_path = store_dir.parse_path(drv_path.as_bytes()).map_err(|error| {
            DrvOutputParseError::InvalidDerivationPath {
                message: error.to_string(),
            }
        })?;
        Self::new(drv_path, output_name)
    }

    /// Derivation store path in this identifier.
    #[must_use]
    pub const fn drv_path(&self) -> &StorePath {
        &self.drv_path
    }

    /// Name of the derivation output.
    #[must_use]
    pub fn output_name(&self) -> &str {
        self.output_name.as_str()
    }

    /// Render Nix's absolute form using the supplied logical store directory.
    #[must_use]
    pub fn render(&self, store_dir: &StoreDir) -> String {
        format!(
            "{}^{}",
            store_dir.render_path(&self.drv_path),
            self.output_name
        )
    }
}

impl fmt::Display for DrvOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}^{}",
            self.drv_path.to_basename(),
            self.output_name
        )
    }
}

impl Serialize for DrvOutput {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let mut output = serializer.serialize_struct("DrvOutput", 2)?;
        output.serialize_field("drvPath", &self.drv_path)?;
        output.serialize_field("outputName", &self.output_name)?;
        output.end()
    }
}

impl FromStr for DrvOutput {
    type Err = DrvOutputParseError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::parse(input)
    }
}

fn split_drv_output(input: &str) -> Result<(&str, &str), DrvOutputParseError> {
    input
        .rsplit_once('^')
        .ok_or(DrvOutputParseError::MissingSeparator)
}

/// Failure to parse a derivation-output identifier.
#[derive(Debug, Error, Eq, PartialEq)]
#[non_exhaustive]
pub enum DrvOutputParseError {
    /// The output component is invalid.
    #[error(transparent)]
    InvalidOutputName(store_path::Error),
    /// The identifier did not contain the `^` separator.
    #[error("derivation-output identifier has no '^' separator")]
    MissingSeparator,
    /// The derivation component was not a valid store path.
    #[error("invalid derivation path: {message}")]
    InvalidDerivationPath {
        /// Store-path parser detail.
        message: String,
    },
}

/// A derived path that resolves to exactly one store path.
///
/// `P` is the representation used for the opaque base. The default is a
/// validated [`StorePath`]; transports may use `String` and validate at the
/// store boundary.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum SingleDerivedPath<P = StorePath> {
    /// A concrete, already resolved path.
    Opaque(P),
    /// One named output of a derivation, which may itself be derived.
    Built {
        /// Path to the producing derivation.
        drv_path: Box<SingleDerivedPath<P>>,
        /// Requested output name.
        output: OutputName,
    },
}

impl<P> SingleDerivedPath<P> {
    /// Return the opaque base and its ordered dynamic-output chain.
    #[must_use]
    pub fn components(&self) -> (&P, Vec<&str>) {
        let mut current = self;
        let mut outputs = Vec::new();
        loop {
            match current {
                Self::Opaque(path) => {
                    outputs.reverse();
                    return (path, outputs);
                }
                Self::Built { drv_path, output } => {
                    outputs.push(output.as_str());
                    current = drv_path;
                }
            }
        }
    }

    /// Convert just the opaque base, preserving every validated output name.
    /// The callback runs once, even for a nested chain.
    pub fn try_map_base<Q, E>(
        &self,
        map: impl FnOnce(&P) -> Result<Q, E>,
    ) -> Result<SingleDerivedPath<Q>, E> {
        let (base, outputs) = self.components();
        let mut path = SingleDerivedPath::Opaque(map(base)?);
        for name in outputs {
            path = SingleDerivedPath::Built {
                drv_path: Box::new(path),
                output: OutputName(name.to_owned()),
            };
        }
        Ok(path)
    }

    /// Return the concrete store-path representation at the base of the chain.
    #[must_use]
    pub fn base(&self) -> &P {
        let mut current = self;
        loop {
            match current {
                Self::Opaque(path) => return path,
                Self::Built { drv_path, .. } => current = drv_path,
            }
        }
    }
}

impl SingleDerivedPath<String> {
    /// Parse a caret-separated path without validating its opaque base.
    ///
    /// This is intended for transport boundaries. Store implementations should
    /// subsequently validate the base with [`Self::try_map_base`].
    pub fn parse(value: &str) -> Result<Self, store_path::Error> {
        parse_string_single(value, '^')
    }

    /// Parse the legacy exclamation-mark-separated form without validating the opaque base.
    pub fn parse_legacy(value: &str) -> Result<Self, store_path::Error> {
        parse_string_single(value, '!')
    }
}

impl SingleDerivedPath<StorePath> {
    /// Parse a caret-separated path for a configured logical store directory.
    pub fn parse_in(store_dir: &StoreDir, value: &str) -> Result<Self, store_path::Error> {
        parse_store_single(store_dir, value, '^')
    }

    /// Parse the legacy exclamation-mark-separated form for a configured store.
    pub fn parse_legacy_in(store_dir: &StoreDir, value: &str) -> Result<Self, store_path::Error> {
        parse_store_single(store_dir, value, '!')
    }

    /// Render the caret-separated form in a configured logical store.
    #[must_use]
    pub fn render(&self, store_dir: &StoreDir) -> String {
        render_single(self, store_dir, '^')
    }

    /// Render the legacy exclamation-mark-separated form in a configured store.
    #[must_use]
    pub fn render_legacy(&self, store_dir: &StoreDir) -> String {
        render_single(self, store_dir, '!')
    }
}

impl FromStr for SingleDerivedPath<StorePath> {
    type Err = store_path::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse_in(&StoreDir::default(), value)
    }
}

impl<P: fmt::Display> fmt::Display for SingleDerivedPath<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (base, outputs) = self.components();
        write!(formatter, "{base}")?;
        for output in outputs {
            write!(formatter, "^{output}")?;
        }
        Ok(())
    }
}

impl<P: Serialize> Serialize for SingleDerivedPath<P> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Opaque(path) => path.serialize(serializer),
            Self::Built { drv_path, output } => {
                let mut path = serializer.serialize_struct("SingleDerivedPath", 2)?;
                path.serialize_field("drvPath", drv_path)?;
                path.serialize_field("output", output)?;
                path.end()
            }
        }
    }
}

/// A derived path that resolves to either one path or a set of outputs.
///
/// [`OutputSelection::All`] represents Nix's `*` wildcard.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DerivedPath<P = StorePath> {
    /// A concrete, already resolved path.
    Opaque(P),
    /// A derivation and the output names requested from it.
    Built {
        /// Path to the producing derivation.
        drv_path: SingleDerivedPath<P>,
        /// Requested output selection.
        outputs: OutputSelection,
    },
}

impl<P> DerivedPath<P> {
    /// Convert the opaque base without rendering or reparsing the expression.
    /// Retains the dynamic chain and the final wildcard or named selection.
    pub fn try_map_base<Q, E>(
        &self,
        map: impl FnOnce(&P) -> Result<Q, E>,
    ) -> Result<DerivedPath<Q>, E> {
        Ok(match self {
            Self::Opaque(path) => DerivedPath::Opaque(map(path)?),
            Self::Built { drv_path, outputs } => DerivedPath::Built {
                drv_path: drv_path.try_map_base(map)?,
                outputs: outputs.clone(),
            },
        })
    }

    /// Return the opaque base at the root of this expression.
    #[must_use]
    pub fn base(&self) -> &P {
        match self {
            Self::Opaque(path) => path,
            Self::Built { drv_path, .. } => drv_path.base(),
        }
    }
}

impl<P: fmt::Display> fmt::Display for DerivedPath<P> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Opaque(path) => write!(formatter, "{path}"),
            Self::Built { drv_path, outputs } => {
                write!(formatter, "{drv_path}^{outputs}")
            }
        }
    }
}

impl<P: Serialize> Serialize for DerivedPath<P> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Opaque(path) => path.serialize(serializer),
            Self::Built { drv_path, outputs } => {
                let mut path = serializer.serialize_struct("DerivedPath", 2)?;
                path.serialize_field("drvPath", drv_path)?;
                path.serialize_field("outputs", outputs)?;
                path.end()
            }
        }
    }
}

impl DerivedPath<StorePath> {
    /// Parse Nix's caret-separated derived-path representation.
    pub fn parse_in(store_dir: &StoreDir, value: &str) -> Result<Self, store_path::Error> {
        parse_store_derived(store_dir, value, '^')
    }

    /// Parse Nix's legacy exclamation-mark-separated representation.
    pub fn parse_legacy_in(store_dir: &StoreDir, value: &str) -> Result<Self, store_path::Error> {
        parse_store_derived(store_dir, value, '!')
    }

    /// Render Nix's caret-separated form in a configured logical store.
    #[must_use]
    pub fn render(&self, store_dir: &StoreDir) -> String {
        render_derived(self, store_dir, '^')
    }

    /// Render Nix's legacy exclamation-mark-separated form in a configured store.
    #[must_use]
    pub fn render_legacy(&self, store_dir: &StoreDir) -> String {
        render_derived(self, store_dir, '!')
    }
}

impl FromStr for DerivedPath<StorePath> {
    type Err = store_path::Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse_in(&StoreDir::default(), value)
    }
}

impl InputDerivation {
    /// Iterate over the explicit output requests rooted at `base`.
    ///
    /// Each request groups the selected outputs of one derivation, in the
    /// order of [`Self::walk`]. An intermediate output that produces another
    /// derivation appears in the chain, and is only requested separately
    /// when explicitly selected. Invalid names are reported as encountered.
    /// An invalid dynamic edge yields one error and skips its subtree.
    ///
    /// ```
    /// use nix_derivation::{InputDerivation, StorePath};
    ///
    /// let base = StorePath::from_parts([1; 20], "generator.drv")?;
    /// let mut input = InputDerivation::default();
    /// input.insert_output_chain(["generated", "out"])?;
    /// input.insert_output_chain(["generated", "dev"])?;
    /// let requests = input.requests(&base).collect::<Result<Vec<_>, _>>()?;
    /// assert_eq!(requests.len(), 1);
    /// assert_eq!(requests[0].to_string(), format!("{base}^generated^dev,out"));
    /// # Ok::<(), nix_derivation::Error>(())
    /// ```
    pub fn requests<'a>(
        &'a self,
        base: &'a StorePath,
    ) -> impl Iterator<Item = Result<DerivedPath, store_path::Error>> + 'a {
        let mut chain = Vec::new();
        self.walk().filter_map(move |node| {
            if let Some(edge) = node.dynamic_output() {
                let parent_depth = node.depth() - 1;
                if chain.len() < parent_depth {
                    // Skip descendants of an edge we already reported as invalid.
                    return None;
                }
                chain.truncate(parent_depth);
                if let Err(error) = store_path::validate_output_name(edge) {
                    return Some(Err(error));
                }
                chain.push(edge);
            }
            let outputs = node.input().outputs();
            if outputs.is_empty() {
                return None;
            }
            Some(
                parse_single(base.clone(), chain.iter().copied(), MAX_DYNAMIC_INPUT_DEPTH)
                    .and_then(|drv_path| {
                        Ok(DerivedPath::Built {
                            drv_path,
                            outputs: OutputSelection::named(outputs)?,
                        })
                    }),
            )
        })
    }
}

fn parse_single<'a, P>(
    base: P,
    outputs: impl Iterator<Item = &'a str>,
    limit: usize,
) -> Result<SingleDerivedPath<P>, store_path::Error> {
    let mut path = SingleDerivedPath::Opaque(base);
    for (depth, output) in outputs.enumerate() {
        if depth >= limit {
            return Err(store_path::Error::DerivedPathTooDeep);
        }
        path = SingleDerivedPath::Built {
            drv_path: Box::new(path),
            output: output.parse()?,
        };
    }
    Ok(path)
}

fn parse_string_single(
    value: &str,
    separator: char,
) -> Result<SingleDerivedPath<String>, store_path::Error> {
    let mut parts = value.split(separator);
    parse_single(
        parts.next().unwrap_or_default().to_owned(),
        parts,
        MAX_DYNAMIC_INPUT_DEPTH + 1,
    )
}

// Only split the basename and output chain. A logical store directory
// may itself contain either separator.
fn store_parts<'a>(
    store_dir: &StoreDir,
    value: &'a str,
    separator: char,
) -> Result<(StorePath, std::str::Split<'a, char>), store_path::Error> {
    let relative = value
        .strip_prefix(store_dir.as_str())
        .ok_or(store_path::Error::NotInStoreDir)?;
    let mut parts = relative.split(separator);
    let base_end = store_dir.as_str().len() + parts.next().unwrap_or_default().len();
    let base = store_dir.parse_path(&value.as_bytes()[..base_end])?;
    Ok((base, parts))
}

fn parse_store_single(
    store_dir: &StoreDir,
    value: &str,
    separator: char,
) -> Result<SingleDerivedPath<StorePath>, store_path::Error> {
    let (base, parts) = store_parts(store_dir, value, separator)?;
    // A single path may have one final output after all its generated edges.
    parse_single(base, parts, MAX_DYNAMIC_INPUT_DEPTH + 1)
}

fn parse_store_derived(
    store_dir: &StoreDir,
    value: &str,
    separator: char,
) -> Result<DerivedPath<StorePath>, store_path::Error> {
    let (base, mut parts) = store_parts(store_dir, value, separator)?;
    let Some(outputs) = parts.next_back() else {
        return Ok(DerivedPath::Opaque(base));
    };
    Ok(DerivedPath::Built {
        drv_path: parse_single(base, parts, MAX_DYNAMIC_INPUT_DEPTH)?,
        outputs: outputs.parse()?,
    })
}

fn render_single(
    value: &SingleDerivedPath<StorePath>,
    store_dir: &StoreDir,
    separator: char,
) -> String {
    let (base, outputs) = value.components();
    let mut rendered = store_dir.render_path(base);
    for output in outputs {
        rendered.push(separator);
        rendered.push_str(output);
    }
    rendered
}

fn render_derived(value: &DerivedPath<StorePath>, store_dir: &StoreDir, separator: char) -> String {
    match value {
        DerivedPath::Opaque(path) => store_dir.render_path(path),
        DerivedPath::Built { drv_path, outputs } => {
            let mut rendered = render_single(drv_path, store_dir, separator);
            rendered.push(separator);
            use std::fmt::Write as _;
            write!(rendered, "{outputs}").expect("writing to a String cannot fail");
            rendered
        }
    }
}
