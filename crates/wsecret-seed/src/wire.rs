use crate::SeedError;

pub(crate) const PUBLIC_BLOB_CAPACITY: usize = 3_072;
pub(crate) const PRIVATE_SECTION_CAPACITY: usize = 3_200;
pub(crate) const PRIVATE_RAW_CAPACITY: usize = 6_400;
pub(crate) const PRIVATE_BASE64_CAPACITY: usize = 8_600;

pub(crate) fn reserve(
    out: &mut Vec<u8>,
    additional: usize,
    capacity: usize,
) -> Result<(), SeedError> {
    let new_len = out
        .len()
        .checked_add(additional)
        .ok_or(SeedError::CapacityExceeded)?;
    if new_len > capacity {
        return Err(SeedError::CapacityExceeded);
    }
    out.reserve(additional);
    Ok(())
}

pub(crate) fn raw(out: &mut Vec<u8>, bytes: &[u8], capacity: usize) -> Result<(), SeedError> {
    reserve(out, bytes.len(), capacity)?;
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn byte(out: &mut Vec<u8>, value: u8, capacity: usize) -> Result<(), SeedError> {
    reserve(out, 1, capacity)?;
    out.push(value);
    Ok(())
}

pub(crate) fn u32be(out: &mut Vec<u8>, value: u32, capacity: usize) -> Result<(), SeedError> {
    raw(out, &value.to_be_bytes(), capacity)
}

pub(crate) fn string(out: &mut Vec<u8>, bytes: &[u8], capacity: usize) -> Result<(), SeedError> {
    let len = u32::try_from(bytes.len()).map_err(|_| SeedError::CapacityExceeded)?;
    u32be(out, len, capacity)?;
    raw(out, bytes, capacity)
}

/// Encode a nonnegative, fixed-width integer using SSH's minimal mpint form.
pub(crate) fn mpint(out: &mut Vec<u8>, bytes: &[u8], capacity: usize) -> Result<(), SeedError> {
    let first = bytes.iter().position(|&b| b != 0);
    let Some(first) = first else {
        return u32be(out, 0, capacity);
    };
    let trimmed = &bytes[first..];
    let pad = trimmed[0] & 0x80 != 0;
    let len = trimmed
        .len()
        .checked_add(usize::from(pad))
        .ok_or(SeedError::CapacityExceeded)?;
    let len = u32::try_from(len).map_err(|_| SeedError::CapacityExceeded)?;
    u32be(out, len, capacity)?;
    if pad {
        byte(out, 0, capacity)?;
    }
    raw(out, trimmed, capacity)
}
