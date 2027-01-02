//! Dependency-aware values for derivation builders.

use crate::{
    DerivationBuilder, Error, InputDerivation, MAX_DYNAMIC_INPUT_DEPTH, StoreDir, StorePath,
    ValidatedDerivation, store_path,
};

/// A command or environment value that carries its store dependencies.
///
/// Concatenation preserves references, including those embedded in flags such
/// as `-I/path/include`. The builder renders paths using its logical store
/// directory. Literal bytes are never scanned for dependencies.
///
/// ```
/// use nix_derivation::{Argument, DerivationBuilder, StorePath};
///
/// let headers = StorePath::from_parts([1; 20], "headers")?;
/// let drv = DerivationBuilder::new("example", "x86_64-linux", "/bin/cc")
///     .input_addressed_output("out")
///     .try_argument(Argument::source(headers.clone()).prefix("-I").suffix("/include"))?
///     .argument("-o")
///     .try_argument(Argument::output("out"))?
///     .build()?;
/// assert!(drv.input_sources().contains(&headers));
/// # Ok::<(), nix_derivation::Error>(())
/// ```
#[derive(Clone, Debug)]
#[must_use]
pub struct Argument(Vec<Part>);

#[derive(Clone, Debug)]
enum Part {
    Literal(Vec<u8>),
    Source(StorePath),
    Input {
        base: StorePath,
        chain: Vec<String>,
        declared_path: Option<StorePath>,
        producer_store: Option<StoreDir>,
    },
    InvalidPathBinding,
    Output(String),
}

impl Argument {
    /// Literal bytes. Command arguments and the executable must render as UTF-8.
    pub fn bytes(value: impl Into<Vec<u8>>) -> Self {
        Self(vec![Part::Literal(value.into())])
    }

    /// Render a store path and add it to the derivation's input sources.
    pub fn source(path: StorePath) -> Self {
        Self(vec![Part::Source(path)])
    }

    /// Request one output of another derivation by its `.drv` path.
    /// Renders a downstream placeholder unless [`Self::with_path`] supplies a path.
    pub fn input(base: StorePath, name: impl Into<String>) -> Self {
        Self::input_chain(base, [name])
    }

    /// Request the last output in a chain, following each earlier output as
    /// a generated derivation. Requests sharing a prefix are merged.
    pub fn input_chain(
        base: StorePath,
        chain: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self(vec![Part::Input {
            base,
            // Keep at most one extra name to report overlong chains at render time.
            chain: chain
                .into_iter()
                .take(MAX_DYNAMIC_INPUT_DEPTH + 2)
                .map(Into::into)
                .collect(),
            declared_path: None,
            producer_store: None,
        }])
    }

    /// Use a validated producer's declared output path, or a downstream
    /// placeholder if that path is unknown. The output must exist and the
    /// consuming builder must use the same logical store.
    pub fn from_output(producer: &ValidatedDerivation, name: &str) -> Result<Self, Error> {
        let output = producer.resolved_output(name).ok_or_else(|| {
            Error::InvalidDerivation(format!(
                "undeclared output {name:?} on {:?}",
                producer.name()
            ))
        })?;
        Ok(Self(vec![Part::Input {
            base: producer.drv_path(),
            chain: vec![name.to_owned()],
            declared_path: output.path.map(|path| path.into_owned()),
            producer_store: Some(producer.store_dir().clone()),
        }]))
    }

    /// Supply the concrete path declared by the producer for [`Self::input`]
    /// or [`Self::input_chain`]. Using a cached realisation would make recipe
    /// identity depend on cache state.
    ///
    /// The builder rejects this binding unless there is exactly one input
    /// and its path has not already been supplied or inferred.
    pub fn with_path(mut self, path: StorePath) -> Self {
        let mut inputs = self
            .0
            .iter_mut()
            .filter(|part| matches!(part, Part::Input { .. }));
        match (inputs.next(), inputs.next()) {
            (
                Some(Part::Input {
                    declared_path,
                    producer_store: None,
                    ..
                }),
                None,
            ) if declared_path.is_none() => *declared_path = Some(path),
            _ => return Self(vec![Part::InvalidPathBinding]),
        }
        self
    }

    /// Refer to an output already declared on this builder by its placeholder.
    pub fn output(name: impl Into<String>) -> Self {
        Self(vec![Part::Output(name.into())])
    }

    /// Prepend literal bytes without a separator.
    pub fn prefix(mut self, value: impl Into<Vec<u8>>) -> Self {
        self.0.insert(0, Part::Literal(value.into()));
        self
    }

    /// Append literal bytes without a separator.
    pub fn suffix(mut self, value: impl Into<Vec<u8>>) -> Self {
        self.0.push(Part::Literal(value.into()));
        self
    }

    /// Join values without inserting a separator.
    pub fn concat(parts: impl IntoIterator<Item = Self>) -> Self {
        Self(parts.into_iter().flat_map(|part| part.0).collect())
    }

    fn render(self, builder: &mut DerivationBuilder) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::new();
        for part in self.0 {
            match part {
                Part::Literal(value) => bytes.extend(value),
                Part::Source(path) => {
                    bytes.extend(builder.store_dir().render_path(&path).into_bytes());
                    builder.input_sources_mut().insert(path);
                }
                Part::Input {
                    base,
                    chain,
                    declared_path,
                    producer_store,
                } => {
                    if let Some(store) = producer_store
                        && &store != builder.store_dir()
                    {
                        return Err(Error::InvalidDerivation(format!(
                            "producer store {store} differs from builder store {}",
                            builder.store_dir()
                        )));
                    }
                    if !base.is_derivation() {
                        return Err(store_path::Error::NotADerivation { path: base }.into());
                    }
                    if chain.len() > MAX_DYNAMIC_INPUT_DEPTH + 1 {
                        return Err(store_path::Error::DerivedPathTooDeep.into());
                    }
                    let rendered = match declared_path {
                        Some(path) => builder.store_dir().render_path(&path),
                        None => store_path::downstream_placeholder(&base, &chain)?,
                    };
                    builder
                        .input_derivations_mut()
                        .entry(base)
                        .or_default()
                        .insert_output_chain(chain)?;
                    bytes.extend(rendered.into_bytes());
                }
                Part::InvalidPathBinding => {
                    return Err(Error::InvalidDerivation(
                        "with_path requires a single input without a supplied or inferred path"
                            .into(),
                    ));
                }
                Part::Output(name) => {
                    if !builder.outputs().contains_key(&name) {
                        return Err(Error::InvalidDerivation(format!(
                            "undeclared output {name:?}"
                        )));
                    }
                    bytes.extend(store_path::hash_placeholder(&name).into_bytes());
                }
            }
        }
        if bytes.contains(&0) {
            return Err(Error::InvalidDerivation(
                "argument contains a NUL byte".into(),
            ));
        }
        Ok(bytes)
    }

    fn text(self, builder: &mut DerivationBuilder, field: &'static str) -> Result<String, Error> {
        String::from_utf8(self.render(builder)?).map_err(|_| Error::InvalidUtf8 { field })
    }
}

impl From<&str> for Argument {
    fn from(value: &str) -> Self {
        Self::bytes(value)
    }
}

impl From<String> for Argument {
    fn from(value: String) -> Self {
        Self::bytes(value)
    }
}

impl DerivationBuilder {
    /// Set the builder executable, recording any inputs in its path.
    ///
    /// Nix does not substitute the builder's own output placeholders in the
    /// executable path, so this rejects [`Argument::output`] anywhere in the value.
    pub fn try_executable(mut self, value: Argument) -> Result<Self, Error> {
        if value.0.iter().any(|part| matches!(part, Part::Output(_))) {
            return Err(Error::InvalidDerivation(
                "builder executable cannot reference its own outputs".into(),
            ));
        }
        let program = value.text(&mut self, "builder")?;
        *self.builder_mut() = program;
        Ok(self)
    }

    /// Append a UTF-8 builder argument and record its input dependencies.
    pub fn try_argument(mut self, value: Argument) -> Result<Self, Error> {
        let argument = value.text(&mut self, "argument")?;
        Ok(self.argument(argument))
    }

    /// Set a byte-valued environment entry and record its dependencies.
    /// The key must contain neither NUL nor `=`.
    /// Replacing an entry keeps previously declared inputs.
    pub fn try_environment(
        mut self,
        key: impl Into<String>,
        value: Argument,
    ) -> Result<Self, Error> {
        let key = key.into();
        if key.contains(['\0', '=']) {
            return Err(Error::InvalidDerivation(format!(
                "environment key {key:?} contains a NUL byte or '='"
            )));
        }
        let bytes = value.render(&mut self)?;
        Ok(self.environment(key, bytes))
    }
}

impl InputDerivation {
    /// Request the last output in a nonempty chain, following each earlier
    /// output as a generated derivation. Existing sibling and direct requests
    /// are preserved. Returns whether the request was new.
    pub fn insert_output_chain(
        &mut self,
        chain: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<bool, Error> {
        let mut names = Vec::new();
        for name in chain {
            if names.len() > MAX_DYNAMIC_INPUT_DEPTH {
                return Err(store_path::Error::DerivedPathTooDeep.into());
            }
            let name = name.into();
            store_path::validate_output_name(&name)?;
            names.push(name);
        }
        let output = names
            .pop()
            .ok_or(store_path::Error::EmptyDownstreamOutputChain)?;
        let mut node = self;
        for name in names {
            node = node.dynamic_outputs.entry(name).or_default();
        }
        Ok(node.insert_output(output))
    }
}
