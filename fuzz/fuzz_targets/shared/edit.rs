//! Edits that fuzz targets make to valid files, so that most inputs pass the checks in front of
//! the code under test. An edit can add or remove bytes as well as change them.

/// Applies each edit in `data` to `file`. An edit is a two-byte offset, a byte that counts the
/// bytes it removes and a byte that counts the bytes it inserts, followed by those bytes.
pub fn apply(file: &mut Vec<u8>, mut data: &[u8]) {
    while let Some((&[high, low, remove, insert], rest)) = data.split_first_chunk::<4>() {
        let start = usize::from(u16::from_be_bytes([high, low])) % (file.len() + 1);
        let end = file.len().min(start + usize::from(remove));
        let (inserted, rest) = rest.split_at(rest.len().min(usize::from(insert)));
        file.splice(start..end, inserted.iter().copied());
        data = rest;
    }
}
