use std::io::Read;

/// Google Play requires 16 KB (0x4000) ELF64 PT_LOAD segment alignment for 64-bit native libraries.
pub const PAGE_SIZE_16KB: u64 = 0x4000;

/// Maximum bytes read from an ELF64 file to reach its program header table.
const MAX_ELF_HEADER_SCAN_BYTES: usize = 4 * 1024 * 1024;

/// Returns `true` if `normalized_entry_path` points to a 64-bit Android native library
/// (`arm64-v8a` or `x86_64`) inside either an `.aab` (base or dynamic feature module)
/// or an `.apk` (`lib/<abi>/*.so`).
pub fn is_64bit_native_so_entry(normalized: &str) -> bool {
    if !normalized.ends_with(".so") {
        return false;
    }
    let parts: Vec<&str> = normalized.split('/').collect();
    match parts.as_slice() {
        // APK layout: lib/<abi>/<libname>.so
        ["lib", abi, file] if !file.is_empty() => matches!(*abi, "arm64-v8a" | "x86_64"),
        // AAB layout: <module>/lib/<abi>/<libname>.so (base or dynamic feature)
        [module, "lib", abi, file] if !module.is_empty() && !file.is_empty() => {
            matches!(*abi, "arm64-v8a" | "x86_64")
        }
        _ => false,
    }
}

/// Extracts the ABI name from either an APK (`lib/<abi>/*.so`) or AAB (`<module>/lib/<abi>/*.so`) path.
pub fn extract_abi_from_entry(normalized: &str) -> Option<&str> {
    let parts: Vec<&str> = normalized.split('/').collect();
    match parts.as_slice() {
        ["lib", abi, file] if !abi.is_empty() && !file.is_empty() => Some(*abi),
        [module, "lib", abi, file] if !module.is_empty() && !abi.is_empty() && !file.is_empty() => {
            Some(*abi)
        }
        _ => None,
    }
}

/// Parses an ELF64 little-endian binary slice and returns `true` if any `PT_LOAD` segment
/// has `p_align < 0x4000` (16 KB). Truncated or non-ELF64 inputs safely return `false`.
pub fn has_unaligned_16kb_pt_load(bytes: &[u8]) -> bool {
    if bytes.len() < 64 {
        return false;
    }
    // ELF magic + EI_CLASS=2 (ELF64) + EI_DATA=1 (little-endian)
    if &bytes[0..4] != b"\x7fELF" || bytes[4] != 2 || bytes[5] != 1 {
        return false;
    }

    let Ok(phoff_bytes) = <[u8; 8]>::try_from(&bytes[32..40]) else {
        return false;
    };
    let Ok(phentsize_bytes) = <[u8; 2]>::try_from(&bytes[54..56]) else {
        return false;
    };
    let Ok(phnum_bytes) = <[u8; 2]>::try_from(&bytes[56..58]) else {
        return false;
    };

    let e_phoff = u64::from_le_bytes(phoff_bytes);
    let e_phentsize = u16::from_le_bytes(phentsize_bytes) as usize;
    let e_phnum = u16::from_le_bytes(phnum_bytes) as usize;

    if e_phentsize < 56 {
        return false;
    }
    let Ok(phoff) = usize::try_from(e_phoff) else {
        return false;
    };

    for i in 0..e_phnum {
        let Some(offset) = i
            .checked_mul(e_phentsize)
            .and_then(|delta| phoff.checked_add(delta))
        else {
            return false;
        };
        let Some(end) = offset.checked_add(56) else {
            return false;
        };
        if end > bytes.len() {
            return false;
        }
        let Ok(ptype_bytes) = <[u8; 4]>::try_from(&bytes[offset..offset + 4]) else {
            return false;
        };
        if u32::from_le_bytes(ptype_bytes) == 1 {
            // PT_LOAD = 1; p_align is at offset +48..+56 in Elf64_Phdr
            let Ok(palign_bytes) = <[u8; 8]>::try_from(&bytes[offset + 48..offset + 56]) else {
                return false;
            };
            if u64::from_le_bytes(palign_bytes) < PAGE_SIZE_16KB {
                return true;
            }
        }
    }

    false
}

/// Streams only the ELF64 header and program header table from `reader` (avoiding full `.so`
/// decompression into memory) and returns `true` if any `PT_LOAD` segment has `p_align < 0x4000`.
pub fn reader_has_unaligned_16kb_pt_load<R: Read>(mut reader: R) -> bool {
    let mut header = [0u8; 64];
    if reader.read_exact(&mut header).is_err() {
        return false;
    }
    if &header[0..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return false;
    }

    let e_phoff = u64::from_le_bytes(header[32..40].try_into().unwrap_or([0; 8]));
    let e_phentsize = u16::from_le_bytes(header[54..56].try_into().unwrap_or([0; 2])) as usize;
    let e_phnum = u16::from_le_bytes(header[56..58].try_into().unwrap_or([0; 2])) as usize;

    if e_phentsize < 56 || e_phnum == 0 {
        return false;
    }

    let Ok(phoff) = usize::try_from(e_phoff) else {
        return false;
    };
    let Some(table_len) = e_phentsize.checked_mul(e_phnum) else {
        return false;
    };
    let Some(total_needed) = phoff.checked_add(table_len) else {
        return false;
    };
    if !(64..=MAX_ELF_HEADER_SCAN_BYTES).contains(&total_needed) {
        return false;
    }

    let mut buf = Vec::with_capacity(total_needed);
    buf.extend_from_slice(&header);
    let remaining = total_needed - 64;
    if remaining > 0 {
        let mut tail = vec![0u8; remaining];
        if reader.read_exact(&mut tail).is_err() {
            return false;
        }
        buf.extend_from_slice(&tail);
    }

    has_unaligned_16kb_pt_load(&buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_minimal_elf64(p_align: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 56];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // little-endian
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
                                                          // PT_LOAD = 1
        buf[64..68].copy_from_slice(&1u32.to_le_bytes());
        // p_align at +48
        buf[64 + 48..64 + 56].copy_from_slice(&p_align.to_le_bytes());
        buf
    }

    #[test]
    fn detects_4kb_unaligned_and_accepts_16kb_aligned() {
        let unaligned = build_minimal_elf64(0x1000);
        let aligned_16k = build_minimal_elf64(0x4000);
        let aligned_64k = build_minimal_elf64(0x10000);

        assert!(has_unaligned_16kb_pt_load(&unaligned));
        assert!(reader_has_unaligned_16kb_pt_load(&unaligned[..]));

        assert!(!has_unaligned_16kb_pt_load(&aligned_16k));
        assert!(!reader_has_unaligned_16kb_pt_load(&aligned_16k[..]));

        assert!(!has_unaligned_16kb_pt_load(&aligned_64k));
        assert!(!has_unaligned_16kb_pt_load(b"not an elf"));
    }

    #[test]
    fn matches_aab_and_apk_64bit_so_paths() {
        assert!(is_64bit_native_so_entry("base/lib/arm64-v8a/libfoo.so"));
        assert!(is_64bit_native_so_entry("feature_cam/lib/x86_64/libbar.so"));
        assert!(is_64bit_native_so_entry("lib/arm64-v8a/libfoo.so"));
        assert!(is_64bit_native_so_entry("lib/x86_64/libbar.so"));

        assert!(!is_64bit_native_so_entry("base/lib/armeabi-v7a/libfoo.so"));
        assert!(!is_64bit_native_so_entry("lib/x86/libfoo.so"));
        assert!(!is_64bit_native_so_entry("base/lib/arm64-v8a/readme.txt"));
    }
}
