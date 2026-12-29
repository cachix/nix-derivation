use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use memchr::{memchr, memchr2};

use crate::{
    CAHash, ContentAddressMethod, Derivation, Error, HashAlgorithm, InputDerivation, Output,
    StoreDir, StorePath,
};

pub(super) fn parse(bytes: &[u8], name: &str, store_dir: StoreDir) -> Result<Derivation, Error> {
    let mut parser = Parser {
        bytes,
        pos: 0,
        store_dir: &store_dir,
    };
    let version = if parser.consume(b"DrvWithVersion(") {
        let version = parser.string("derivation ATerm version")?;
        if version != "xp-dyn-drv" {
            return parser.fail(format!("unknown derivation ATerm version {version:?}"));
        }
        parser.expect(b",")?;
        Version::Dynamic
    } else {
        parser.expect(b"Derive(")?;
        Version::Traditional
    };

    // Nix uses std::map::emplace here: the first duplicate output wins.
    let mut outputs = BTreeMap::new();
    parser.for_each_in_list(|p| {
        let (output_name, output) = p.output()?;
        outputs.entry(output_name).or_insert(output);
        Ok(())
    })?;
    parser.expect(b",")?;
    let input_derivations = parser.map(|p| {
        let path = p.store_path("input derivation path")?;
        p.expect(b",")?;
        let input = p.input_derivation(version, 0)?;
        Ok((path, input))
    })?;
    parser.expect(b",")?;
    let input_sources = parser.store_path_set()?;
    parser.expect(b",")?;
    let system = parser.string("system")?;
    parser.expect(b",")?;
    let builder = parser.string("builder")?;
    parser.expect(b",")?;
    let arguments = parser.string_vec("argument")?;
    parser.expect(b",")?;
    let mut environment = parser.map(|p| {
        let key = p.string("environment key")?;
        p.expect(b",")?;
        let value = p.bytes()?;
        Ok((key, value))
    })?;
    parser.expect(b")")?;
    if parser.pos != bytes.len() {
        return parser.fail("trailing bytes after derivation");
    }
    // Nix extracts this transport entry into its structured-attributes field.
    // Validate it now, but defer building and sorting the JSON tree until a
    // caller actually serializes or materializes the structured attributes.
    let structured_attrs = environment
        .remove("__json")
        .map(crate::structured_attrs::StructuredAttrs::parse)
        .transpose()?;

    let derivation = Derivation {
        store_dir,
        name: name.to_owned(),
        outputs,
        input_derivations,
        input_sources,
        system,
        builder,
        arguments,
        environment,
        structured_attrs,
        aterm_size_hint: bytes.len(),
    };
    derivation.finish_parse()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Version {
    Traditional,
    Dynamic,
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    store_dir: &'a StoreDir,
}

impl<'a> Parser<'a> {
    fn fail<T>(&self, message: impl Into<String>) -> Result<T, Error> {
        Err(Error::Parse {
            offset: self.pos,
            message: message.into(),
        })
    }

    #[inline]
    fn expect(&mut self, expected: &[u8]) -> Result<(), Error> {
        if self.consume(expected) {
            Ok(())
        } else {
            self.fail_expected(expected)
        }
    }

    #[cold]
    fn fail_expected(&self, expected: &[u8]) -> Result<(), Error> {
        self.fail(format!("expected {:?}", String::from_utf8_lossy(expected)))
    }

    fn consume(&mut self, expected: &[u8]) -> bool {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            true
        } else {
            false
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        Ok(self.bytes_cow()?.into_owned())
    }

    // Keep the unescaped case in the caller so it can elide the temporary Cow.
    #[inline(always)]
    fn bytes_cow(&mut self) -> Result<Cow<'a, [u8]>, Error> {
        self.expect(b"\"")?;
        let bytes = &self.bytes[self.pos..];
        let Some(end) = memchr2(b'"', b'\\', bytes) else {
            return self.fail("unterminated string");
        };
        if bytes[end] == b'"' {
            self.pos += end + 1;
            return Ok(Cow::Borrowed(&bytes[..end]));
        }
        self.escaped_bytes(end).map(Cow::Owned)
    }

    fn escaped_bytes(&mut self, first_escape: usize) -> Result<Vec<u8>, Error> {
        // Find the closing quote before allocating, even for long JSON strings.
        let bytes = &self.bytes[self.pos..];
        let mut end = first_escape;
        while bytes[end] == b'\\' {
            end += 2;
            let Some(rest) = bytes.get(end..) else {
                return self.fail("unterminated escape in string");
            };
            let Some(relative) = memchr2(b'"', b'\\', rest) else {
                return self.fail("unterminated string");
            };
            end += relative;
        }
        self.pos += end + 1;
        let content = &bytes[..end];
        let mut decoded = Vec::with_capacity(content.len());
        let mut start = 0;
        let mut escape = first_escape;
        loop {
            decoded.extend_from_slice(&content[start..escape]);
            decoded.push(match content[escape + 1] {
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                // Nix accepts every other escaped byte as itself.
                other => other,
            });
            start = escape + 2;
            let Some(relative) = memchr(b'\\', &content[start..]) else {
                decoded.extend_from_slice(&content[start..]);
                return Ok(decoded);
            };
            escape = start + relative;
        }
    }

    #[inline]
    fn string(&mut self, field: &'static str) -> Result<String, Error> {
        match self.bytes_cow()? {
            Cow::Borrowed(bytes) => std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| Error::InvalidUtf8 { field }),
            Cow::Owned(bytes) => String::from_utf8(bytes).map_err(|_| Error::InvalidUtf8 { field }),
        }
    }

    fn list<T>(
        &mut self,
        mut element: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let mut values = Vec::new();
        self.for_each_in_list(|p| {
            values.push(element(p)?);
            Ok(())
        })?;
        Ok(values)
    }

    fn for_each_in_list(
        &mut self,
        mut element: impl FnMut(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.expect(b"[")?;
        if self.consume(b"]") {
            return Ok(());
        }
        loop {
            element(self)?;
            if self.consume(b"]") {
                return Ok(());
            }
            self.expect(b",")?;
        }
    }

    fn map<K: Ord, V>(
        &mut self,
        mut entry: impl FnMut(&mut Self) -> Result<(K, V), Error>,
    ) -> Result<BTreeMap<K, V>, Error> {
        if self.consume(b"[]") {
            return Ok(BTreeMap::new());
        }
        // Most environment maps have several entries. Keep bulk construction
        // for large sorted maps, where inserting each key separately is costly.
        let mut entries = Vec::with_capacity(8);
        self.for_each_in_list(|p| {
            p.expect(b"(")?;
            entries.push(entry(p)?);
            p.expect(b")")
        })?;
        // Nix uses insert-or-assign for input derivations and environment
        // entries. Canonical ATerms never contain duplicates, but matching the
        // parser makes non-canonical inputs deterministic.
        Ok(entries.into_iter().collect())
    }

    fn string_vec(&mut self, field: &'static str) -> Result<Vec<String>, Error> {
        self.list(|p| p.string(field))
    }

    fn string_set(&mut self, field: &'static str) -> Result<BTreeSet<String>, Error> {
        Ok(self.string_vec(field)?.into_iter().collect())
    }

    fn store_path(&mut self, field: &'static str) -> Result<StorePath, Error> {
        let store_dir = self.store_dir;
        let result = store_dir.parse_path(&self.bytes_cow()?);
        result.map_err(|error| Error::Parse {
            offset: self.pos,
            message: format!("invalid {field}: {error}"),
        })
    }

    fn store_path_set(&mut self) -> Result<BTreeSet<StorePath>, Error> {
        Ok(self
            .list(|p| p.store_path("input source path"))?
            .into_iter()
            .collect())
    }

    fn input_derivation(
        &mut self,
        version: Version,
        depth: usize,
    ) -> Result<InputDerivation, Error> {
        if depth > crate::MAX_DYNAMIC_INPUT_DEPTH {
            return self.fail("dynamic input derivation nesting exceeds 256 levels");
        }
        if version == Version::Traditional || self.peek() == Some(b'[') {
            return Ok(InputDerivation {
                outputs: self.string_set("input derivation output name")?,
                dynamic_outputs: BTreeMap::new(),
            });
        }
        if self.peek() != Some(b'(') {
            return self.fail("invalid dynamic input derivation node");
        }
        self.expect(b"(")?;
        let outputs = self.string_set("input derivation output name")?;
        self.expect(b",")?;
        let dynamic_outputs = self.map(|p| {
            let name = p.string("dynamic derivation output name")?;
            p.expect(b",")?;
            let child = p.input_derivation(Version::Dynamic, depth + 1)?;
            Ok((name, child))
        })?;
        self.expect(b")")?;
        Ok(InputDerivation {
            outputs,
            dynamic_outputs,
        })
    }

    fn output(&mut self) -> Result<(String, Output), Error> {
        self.expect(b"(")?;
        let output_name = self.string("output name")?;
        self.expect(b",")?;
        let path = self.bytes_cow()?;
        self.expect(b",")?;
        let method_algo = self.bytes_cow()?;
        self.expect(b",")?;
        let hash = self.bytes_cow()?;
        self.expect(b")")?;

        let output = if method_algo.is_empty() {
            if path.is_empty() {
                Output::Deferred
            } else {
                Output::InputAddressed {
                    path: self.store_dir.parse_path(&path)?,
                }
            }
        } else {
            let (method, algorithm_bytes) = ContentAddressMethod::parse_prefix(&method_algo);
            let hash_algorithm =
                HashAlgorithm::parse_bytes(algorithm_bytes).map_err(|error| Error::Parse {
                    offset: self.pos,
                    message: error.to_string(),
                })?;
            if hash.as_ref() == b"impure" {
                if !path.is_empty() {
                    return self.fail("impure output must not specify a path");
                }
                Output::Impure {
                    method,
                    hash_algorithm,
                }
            } else if hash.is_empty() {
                if !path.is_empty() {
                    return self.fail("floating content-addressed output must not specify a path");
                }
                Output::Floating {
                    method,
                    hash_algorithm,
                }
            } else {
                // Nix validates but does not retain the serialized fixed path;
                // canonical serialization recomputes it from the content
                // address and the out-of-band derivation name.
                self.store_dir.validate_path(&path)?;
                let ca = fixed_content_address(method, hash_algorithm, &hash)?;
                Output::Fixed { ca }
            }
        };
        Ok((output_name, output))
    }
}

fn fixed_content_address(
    method: ContentAddressMethod,
    algorithm: HashAlgorithm,
    encoded: &[u8],
) -> Result<CAHash, Error> {
    let mut buffer = [0; 64];
    let digest = algorithm
        .decode_hex(encoded, &mut buffer)
        .ok_or_else(|| invalid_digest(algorithm, encoded))?;
    Ok(CAHash::from_parts(method, algorithm, digest)?)
}

#[cold]
fn invalid_digest(algorithm: HashAlgorithm, encoded: &[u8]) -> Error {
    if encoded.len().is_multiple_of(2) && encoded.iter().all(u8::is_ascii_hexdigit) {
        return crate::hash::Error::WrongLength {
            algo: algorithm,
            expected: algorithm.digest_len(),
            got: encoded.len() / 2,
        }
        .into();
    }
    Error::Parse {
        offset: 0,
        message: if std::str::from_utf8(encoded).is_err() {
            "fixed output digest is not ASCII base16"
        } else {
            "fixed output digest is not valid base16"
        }
        .to_owned(),
    }
}
