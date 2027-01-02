//! Single-pass replacement of fixed-width Nix output placeholders.

use memchr::memchr_iter;
use std::borrow::Cow;
use std::collections::HashMap;
use std::collections::hash_map::Entry;

const WIDTH: usize = 1 + crate::nixbase32::encoded_len(32);

pub(crate) fn candidates(value: &[u8]) -> impl Iterator<Item = (usize, &str)> {
    memchr_iter(b'/', value).filter_map(|start| {
        let candidate = value.get(start..start + WIDTH)?;
        Some((start, std::str::from_utf8(candidate).ok()?))
    })
}

#[derive(Debug, Default)]
pub(crate) struct Rewrites(HashMap<String, String>);

impl Rewrites {
    pub(crate) fn insert(&mut self, placeholder: String, path: String) -> Result<(), crate::Error> {
        debug_assert_eq!(placeholder.len(), WIDTH);
        match self.0.entry(placeholder) {
            Entry::Vacant(slot) => {
                slot.insert(path);
            }
            Entry::Occupied(slot) if slot.get() != &path => {
                return Err(crate::Error::InvalidDerivation(format!(
                    "conflicting paths for output placeholder {}",
                    slot.key()
                )));
            }
            Entry::Occupied(_) => {}
        }
        Ok(())
    }

    pub(crate) fn rewrite_bytes(&self, value: &[u8]) -> Option<Vec<u8>> {
        let mut cursor = 0;
        let mut output = None;
        for (start, candidate) in candidates(value) {
            if start < cursor {
                continue;
            }
            let Some(replacement) = self.0.get(candidate) else {
                continue;
            };
            let buf = output.get_or_insert_with(|| Vec::with_capacity(value.len()));
            buf.extend_from_slice(&value[cursor..start]);
            buf.extend_from_slice(replacement.as_bytes());
            cursor = start + WIDTH;
        }
        let mut output = output?;
        output.extend_from_slice(&value[cursor..]);
        Some(output)
    }

    pub(crate) fn rewrite<'a>(&self, value: &'a str) -> Cow<'a, str> {
        match self.rewrite_bytes(value.as_bytes()) {
            Some(bytes) => Cow::Owned(
                String::from_utf8(bytes).expect("placeholders and replacements preserve UTF-8"),
            ),
            None => Cow::Borrowed(value),
        }
    }

    pub(crate) fn rewrite_in_place(&self, value: &mut String) {
        if let Cow::Owned(new) = self.rewrite(value) {
            *value = new;
        }
    }
}

impl std::ops::Index<&str> for Rewrites {
    type Output = String;
    fn index(&self, key: &str) -> &String {
        &self.0[key]
    }
}
