const PATH: &str = "/nix/store/00000000000000000000000000000000-bench";

pub fn fixture(target_size: usize) -> Vec<u8> {
    let prefix = format!(
        "Derive([(\"out\",\"{PATH}\",\"\",\"\")],[],[],\"x86_64-linux\",\"/bin/sh\",[\"-c\",\"printf benchmark\"],["
    );
    let suffix = "\")])";
    let final_prefix = "(\"payload\",\"";
    assert!(target_size >= prefix.len() + final_prefix.len() + suffix.len());
    let mut bytes = Vec::with_capacity(target_size);
    bytes.extend_from_slice(prefix.as_bytes());

    // Many entries exercise map allocation, sorting, and short-string parsing
    // like a real package derivation; one final value pads to the exact size.
    let mut entries = 0;
    loop {
        let separator = usize::from(entries != 0);
        let entry = format!("(\"key-{entries:04}\",\"{}\")", "x".repeat(96));
        let final_separator = 1;
        if bytes.len()
            + separator
            + entry.len()
            + final_separator
            + final_prefix.len()
            + suffix.len()
            > target_size
        {
            break;
        }
        if separator != 0 {
            bytes.push(b',');
        }
        bytes.extend_from_slice(entry.as_bytes());
        entries += 1;
    }
    if entries != 0 {
        bytes.push(b',');
    }
    bytes.extend_from_slice(final_prefix.as_bytes());
    bytes.resize(target_size - suffix.len(), b'x');
    bytes.extend_from_slice(suffix.as_bytes());
    assert_eq!(bytes.len(), target_size);
    bytes
}
