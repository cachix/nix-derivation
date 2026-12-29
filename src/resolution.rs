//! Store-independent resolution of requested derivation outputs.

use crate::rewrite::{Rewrites, candidates};
use crate::{Derivation, Error, SingleDerivedPath, StorePath, ValidatedDerivation, store_path};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// One realised output in a dynamic derivation input chain.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DynamicOutputReplacement {
    /// Input derivation where the dynamic output chain begins.
    pub base_derivation: StorePath,
    /// Output names followed from the base derivation to the realised output.
    pub output_chain: Vec<String>,
    /// Concrete store path produced by the final output in the chain.
    pub realised_path: StorePath,
}

/// Store-independent facts needed to resolve all dynamic derivation inputs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DynamicInputResolution {
    /// Placeholder-to-path replacements for realised outputs in dynamic chains.
    pub replacements: Vec<DynamicOutputReplacement>,
    /// Realised leaf outputs that become direct source inputs.
    pub input_sources: BTreeSet<StorePath>,
}

/// Failure to resolve an output or rebuild the rewritten derivation.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum DynamicResolutionError<E> {
    /// An invalid declaration or inconsistent result.
    #[error(transparent)]
    Derivation(#[from] Error),
    /// The caller could not realize a requested output.
    #[error("failed to resolve {path}: {error}")]
    Resolve {
        /// Full output chain starting at the input derivation.
        path: SingleDerivedPath,
        /// Error returned by the caller.
        error: E,
    },
}

impl ValidatedDerivation {
    /// Resolve all input derivations, replacing placeholders and computing output paths.
    ///
    /// The callback receives each direct request once, including requests nested
    /// under generated derivations. Intermediate generated derivations are requested
    /// only when used as placeholders or explicitly selected. Only explicitly
    /// selected outputs become sources.
    pub fn try_resolve_dynamic_inputs<E>(
        self,
        mut resolve: impl FnMut(&SingleDerivedPath) -> Result<StorePath, E>,
    ) -> Result<Self, DynamicResolutionError<E>> {
        self.resolve_inputs(
            |path| {
                resolve(path).map_err(|error| DynamicResolutionError::Resolve {
                    path: path.clone(),
                    error,
                })
            },
            None,
        )
    }

    /// Resolve inputs using a precomputed set of replacements.
    ///
    /// Every requested output must be supplied, and the source set must match the
    /// realized requests exactly. Prefer [`Self::try_resolve_dynamic_inputs`] to
    /// derive the source set automatically.
    pub fn resolve_dynamic_inputs(self, resolution: DynamicInputResolution) -> Result<Self, Error> {
        let mut supplied = BTreeMap::new();
        for replacement in resolution.replacements {
            let DynamicOutputReplacement {
                base_derivation,
                output_chain,
                realised_path,
            } = replacement;
            let Some((last, prefix)) = output_chain.split_last() else {
                return Err(store_path::Error::EmptyDownstreamOutputChain.into());
            };
            let node = self
                .input_derivations()
                .get(&base_derivation)
                .and_then(|input| {
                    prefix
                        .iter()
                        .try_fold(input, |node, name| node.dynamic_outputs().get(name))
                })
                .filter(|node| {
                    node.outputs().contains(last) || node.dynamic_outputs().contains_key(last)
                })
                .ok_or_else(|| {
                    Error::InvalidDerivation("resolution names an undeclared input output".into())
                })?;
            if node.dynamic_outputs().contains_key(last) && !realised_path.is_derivation() {
                return Err(store_path::Error::NotADerivation {
                    path: realised_path,
                }
                .into());
            }
            let path = derived_path(&base_derivation, output_chain.iter().map(String::as_str))?;
            if let Some(previous) = supplied.insert(path, realised_path.clone())
                && previous != realised_path
            {
                return Err(Error::InvalidDerivation(
                    "conflicting dynamic input resolutions".into(),
                ));
            }
        }
        self.resolve_inputs(
            |path| {
                supplied
                    .remove(path)
                    .ok_or_else(|| Error::MissingDynamicOutput(path.clone()))
            },
            Some(resolution.input_sources),
        )
    }

    fn resolve_inputs<E: From<Error>>(
        self,
        mut resolve: impl FnMut(&SingleDerivedPath) -> Result<StorePath, E>,
        expected_sources: Option<BTreeSet<StorePath>>,
    ) -> Result<Self, E> {
        let mut rewrites = Rewrites::default();
        let mut sources = BTreeSet::new();
        // An intermediate edge need not be visible to the builder. In particular,
        // Nix's try-resolve fixture only names the final output.
        let mut used = None;
        for (base, tree) in self.input_derivations() {
            let mut chain = Vec::new();
            for node in tree.walk() {
                if let Some(edge) = node.dynamic_output() {
                    chain.truncate(node.depth() - 1);
                    chain.push(edge);
                }
                let input = node.input();
                let intermediates = input
                    .dynamic_outputs()
                    .keys()
                    .filter(|name| !input.outputs().contains(*name));
                for name in input.outputs().iter().chain(intermediates) {
                    let direct = input.outputs().contains(name);
                    let names = chain.iter().copied().chain(std::iter::once(name.as_str()));
                    let placeholder = store_path::downstream_placeholder(base, names.clone())
                        .map_err(Error::from)?;
                    if !direct
                        && !used
                            .get_or_insert_with(|| self.placeholder_candidates())
                            .contains(placeholder.as_str())
                    {
                        continue;
                    }
                    let path = derived_path(base, names)?;
                    let realized = resolve(&path)?;
                    if input.dynamic_outputs().contains_key(name) && !realized.is_derivation() {
                        return Err(Error::from(store_path::Error::NotADerivation {
                            path: realized,
                        })
                        .into());
                    }
                    rewrites.insert(placeholder, realized.to_absolute_path_in(self.store_dir()))?;
                    if direct {
                        sources.insert(realized);
                    }
                }
            }
        }
        if expected_sources.is_some_and(|expected| expected != sources) {
            return Err(Error::InvalidDerivation(
                "realized input sources do not match requested outputs".into(),
            )
            .into());
        }
        if self.input_derivations().is_empty() {
            return Ok(self);
        }
        let mut builder = self.into_builder();
        builder.input_derivations_mut().clear();
        builder.input_sources_mut().extend(sources);
        rewrites.rewrite_in_place(builder.builder_mut());
        for argument in builder.arguments_mut() {
            rewrites.rewrite_in_place(argument);
        }
        let environment = builder.environment_mut();
        for (mut key, mut value) in std::mem::take(environment) {
            rewrites.rewrite_in_place(&mut key);
            if let Some(new) = rewrites.rewrite_bytes(&value) {
                value = new;
            }
            if environment.insert(key, value).is_some() {
                return Err(Error::InvalidDerivation(
                    "duplicate environment key after input resolution".into(),
                )
                .into());
            }
        }
        if let Some(attrs) = builder.structured_attrs_mut() {
            *attrs = attrs.rewritten(&rewrites)?;
        }
        Ok(builder.build()?)
    }
}

impl Derivation {
    fn placeholder_candidates(&self) -> HashSet<&str> {
        std::iter::once(self.builder.as_bytes())
            .chain(self.arguments.iter().map(String::as_bytes))
            .chain(
                self.environment
                    .iter()
                    .flat_map(|(k, v)| [k.as_bytes(), v.as_slice()]),
            )
            .chain(
                self.structured_attrs
                    .iter()
                    .map(|attrs| attrs.canonical_json()),
            )
            .flat_map(candidates)
            .map(|(_, candidate)| candidate)
            .collect()
    }
}

fn derived_path<'a>(
    base: &StorePath,
    mut names: impl Iterator<Item = &'a str>,
) -> Result<SingleDerivedPath, Error> {
    names.try_fold(SingleDerivedPath::Opaque(base.clone()), |path, name| {
        Ok(SingleDerivedPath::Built {
            drv_path: Box::new(path),
            output: name.parse()?,
        })
    })
}
