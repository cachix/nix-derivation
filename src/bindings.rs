//! Prepare references to a derivation's own outputs immediately before execution.

use std::collections::{BTreeMap, BTreeSet};

use memchr::memmem;
use sha2::{Digest as _, Sha256};

use crate::rewrite::Rewrites;
use crate::{Derivation, Error, StoreDir, StorePath, nixbase32, store_path};

/// A builder environment entry, possibly backed by a file in the build directory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BuilderBinding {
    /// Variable to set, including the `Path` suffix for a file binding.
    pub variable: String,
    /// For `passAsFile`, write `value` to this basename and set `variable` to
    /// the file's path as seen by the builder.
    pub file: Option<String>,
    /// Raw environment value or file contents after output expansion.
    pub value: Vec<u8>,
}

/// A reusable mapping from output references to the paths seen by the builder.
///
/// Supply the same destinations to [`crate::Derivation::structured_attrs_files_with_output_paths`]
/// when using structured attributes. The caller chooses scratch paths and
/// performs any filesystem operations.
///
/// ```
/// use nix_derivation::{OutputRewrites, StoreDir, StorePath, store_path};
/// use std::collections::BTreeMap;
///
/// let store = StoreDir::default();
/// let scratch = StorePath::from_parts([1; 20], "example")?;
/// let paths = BTreeMap::from([("out".into(), scratch.clone())]);
/// let rewrites = OutputRewrites::new(&store, &paths)?;
/// let placeholder = store_path::hash_placeholder("out");
/// assert_eq!(rewrites.argument(placeholder.clone()), store.render_path(&scratch));
///
/// let environment = BTreeMap::from([
///     ("passAsFile".into(), b"script".to_vec()),
///     ("script".into(), format!("echo {placeholder}").into_bytes()),
/// ]);
/// let binding = rewrites.bindings(environment).find(|b| b.variable == "scriptPath").unwrap();
/// assert!(binding.file.unwrap().starts_with(".attr-"));
/// assert_eq!(binding.value, format!("echo {}", store.render_path(&scratch)).as_bytes());
/// # Ok::<(), nix_derivation::Error>(())
/// ```
#[derive(Debug)]
pub struct OutputRewrites {
    placeholders: Rewrites,
    redirects: OutputRedirects,
}

impl OutputRewrites {
    /// Expand placeholders only. Use [`Self::for_derivation`] when redirecting
    /// an output whose final path is already known.
    pub fn new(
        store: &StoreDir,
        output_paths: &BTreeMap<String, StorePath>,
    ) -> Result<Self, Error> {
        let mut rewrites = Rewrites::default();
        for (name, path) in output_paths {
            store_path::validate_output_name(name)?;
            rewrites.insert(store_path::hash_placeholder(name), store.render_path(path))?;
        }
        Ok(Self {
            placeholders: rewrites,
            redirects: OutputRedirects::default(),
        })
    }

    /// Expand placeholders and redirect references to known output paths.
    ///
    /// Supply the builder's destination for every output. During a rebuild,
    /// keep the store path name and change only the hash part. A scratch hash
    /// cannot itself be redirected. Like Nix, this replaces the hash even
    /// where it appears outside a full store path.
    pub fn for_derivation(
        drv: &Derivation,
        output_paths: &BTreeMap<String, StorePath>,
    ) -> Result<Self, Error> {
        let redirects =
            OutputRedirects::for_derivation(drv, output_paths, Error::InvalidDerivation)?;
        let mut rewrites = Self::new(drv.store_dir(), output_paths)?;
        rewrites.redirects = redirects;
        Ok(rewrites)
    }

    fn rewrite(&self, value: Vec<u8>) -> Vec<u8> {
        let mut value = self.placeholders.rewrite_bytes(&value).unwrap_or(value);
        self.redirects.apply(&mut value);
        value
    }

    /// Expand known placeholders once, then apply any output redirects.
    #[must_use]
    pub fn argument(&self, mut argument: String) -> String {
        if self.redirects.0.is_empty() {
            self.placeholders.rewrite_in_place(&mut argument);
            return argument;
        }
        String::from_utf8(self.rewrite(argument.into_bytes()))
            .expect("output paths and ASCII hash replacements preserve UTF-8")
    }

    /// Expand environment names and values and turn `passAsFile` entries into
    /// file bindings. Apply them in order so a later variable of the same
    /// name takes precedence. Missing and repeated names have no extra effect.
    ///
    /// For structured attributes, use the structured files instead of these
    /// bindings. Output expansion in arguments applies in both modes.
    pub fn bindings(
        &self,
        environment: BTreeMap<String, Vec<u8>>,
    ) -> impl Iterator<Item = BuilderBinding> + '_ {
        let pass_as_file: BTreeSet<Vec<u8>> = environment
            .get("passAsFile")
            .into_iter()
            .flat_map(|bytes| bytes.split(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r')))
            .filter(|name| !name.is_empty())
            .map(<[u8]>::to_vec)
            .collect();

        environment.into_iter().map(move |(mut variable, value)| {
            let file = pass_as_file.contains(variable.as_bytes()).then(|| {
                let digest = Sha256::digest(variable.as_bytes());
                variable.push_str("Path");
                format!(".attr-{}", nixbase32::encode(&digest))
            });
            // Nix selects files and hashes their original keys before
            // rewriting the complete name=value string for execution.
            BuilderBinding {
                variable: self.argument(variable),
                file,
                value: self.rewrite(value),
            }
        })
    }
}

/// Nix applies hash substitutions in lexical order after expanding placeholders.
#[derive(Debug, Default)]
pub(super) struct OutputRedirects(BTreeMap<String, String>);

impl OutputRedirects {
    pub(super) fn for_derivation(
        drv: &Derivation,
        output_paths: &BTreeMap<String, StorePath>,
        invalid: fn(String) -> Error,
    ) -> Result<Self, Error> {
        if !drv.outputs().keys().eq(output_paths.keys()) {
            return Err(invalid(
                "concrete output paths do not match the derivation outputs".to_owned(),
            ));
        }
        let mut redirects = BTreeMap::new();
        for resolved in drv.iter_resolved_outputs() {
            let (name, output) = resolved?;
            let Some(path) = output.path else { continue };
            let scratch = &output_paths[name];
            if scratch.name() != path.name() {
                return Err(invalid(format!(
                    "scratch path for output {name:?} must keep the store path name {:?}",
                    path.name()
                )));
            }
            if path.digest() != scratch.digest() {
                redirects.insert(
                    nixbase32::encode(path.digest()),
                    nixbase32::encode(scratch.digest()),
                );
            }
        }
        // Placeholders already expand to scratch paths before redirects run.
        if let Some(hash) = redirects
            .values()
            .find(|hash| redirects.contains_key(*hash))
        {
            return Err(invalid(format!(
                "scratch hash {hash} is itself redirected by another output"
            )));
        }
        Ok(Self(redirects))
    }

    pub(super) fn apply(&self, bytes: &mut [u8]) {
        if bytes.len() < nixbase32::encoded_len(store_path::DIGEST_LEN) {
            return;
        }
        for (from, to) in &self.0 {
            let mut rest = &mut *bytes;
            let finder = memmem::Finder::new(from);
            while let Some(start) = finder.find(rest) {
                let (hash, tail) = rest[start..].split_at_mut(from.len());
                hash.copy_from_slice(to.as_bytes());
                rest = tail;
            }
        }
    }
}
