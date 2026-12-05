//! Bounds for the packed 32-bit shared surface used by window-manager IPC.

/// An addressable, nonempty Rust slice of packed pixels.
pub fn byte_len(width: u32, height: u32) -> Option<usize> {
    let bytes = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(core::mem::size_of::<u32>())?;
    (bytes > 0 && bytes <= isize::MAX as usize).then_some(bytes)
}

pub fn fits_mapping(width: u32, height: u32, bytes: u64) -> bool {
    byte_len(width, height).is_some_and(|needed| needed as u64 <= bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requires_all_pixels_in_both_dimensions() {
        assert!(fits_mapping(120, 100, 48_000));
        assert!(!fits_mapping(120, 100, 47_999));
        assert!(!fits_mapping(120, 101, 48_000));
    }

    #[test]
    fn rejects_empty_or_unaddressable_layouts() {
        assert_eq!(byte_len(0, 760), None);
        assert_eq!(byte_len(1260, 0), None);
        assert_eq!(byte_len(u32::MAX, u32::MAX), None);
        assert_eq!(byte_len(1260, 760), Some(3_830_400));
    }
}
