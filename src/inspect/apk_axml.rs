use std::collections::BTreeSet;

use crate::inspect::ManifestInfo;

const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_TYPE: u16 = 0x0003;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;

const UTF8_FLAG: u32 = 1 << 8;

const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;

// Standard Android framework attribute resource IDs (fallback if string names are stripped)
const ATTR_RES_NAME: u32 = 0x0101_0003;
const ATTR_RES_DEBUGGABLE: u32 = 0x0101_000f;
const ATTR_RES_MIN_SDK: u32 = 0x0101_020c;
const ATTR_RES_VERSION_CODE: u32 = 0x0101_021b;
const ATTR_RES_VERSION_NAME: u32 = 0x0101_021c;
const ATTR_RES_TARGET_SDK: u32 = 0x0101_0270;

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    let arr: [u8; 2] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u16::from_le_bytes(arr))
}

fn read_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let arr: [u8; 4] = bytes.get(offset..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

fn read_i32(bytes: &[u8], offset: usize) -> Option<i32> {
    read_u32(bytes, offset).map(|v| v as i32)
}

fn read_utf8_len(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let b0 = *bytes.get(*pos)?;
    *pos += 1;
    if (b0 & 0x80) != 0 {
        let b1 = *bytes.get(*pos)?;
        *pos += 1;
        Some(((usize::from(b0 & 0x7f)) << 8) | usize::from(b1))
    } else {
        Some(usize::from(b0))
    }
}

fn parse_string_pool(chunk: &[u8], header_size: usize) -> Option<Vec<String>> {
    if chunk.len() < 28 || header_size < 28 {
        return None;
    }
    let string_count = read_u32(chunk, 8)? as usize;
    let flags = read_u32(chunk, 16)?;
    let strings_start = read_u32(chunk, 20)? as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    // Guard against absurd string counts in malformed files
    if string_count > 1_000_000 || strings_start > chunk.len() {
        return None;
    }

    let mut out = Vec::with_capacity(string_count.min(4096));
    for i in 0..string_count {
        let off_pos = header_size.checked_add(i.checked_mul(4)?)?;
        let rel_offset = read_u32(chunk, off_pos)? as usize;
        let mut pos = strings_start.checked_add(rel_offset)?;
        if pos >= chunk.len() {
            out.push(String::new());
            continue;
        }

        if is_utf8 {
            // Skip UTF-16 char count, then read UTF-8 byte length
            let _utf16_len = read_utf8_len(chunk, &mut pos)?;
            let byte_len = read_utf8_len(chunk, &mut pos)?;
            let end = pos.checked_add(byte_len)?;
            if end > chunk.len() {
                return None;
            }
            let s = String::from_utf8_lossy(&chunk[pos..end]).into_owned();
            out.push(s);
        } else {
            let first = read_u16(chunk, pos)?;
            pos += 2;
            let char_len = if (first & 0x8000) != 0 {
                let second = read_u16(chunk, pos)?;
                pos += 2;
                ((usize::from(first & 0x7fff)) << 16) | usize::from(second)
            } else {
                usize::from(first)
            };
            let byte_len = char_len.checked_mul(2)?;
            let end = pos.checked_add(byte_len)?;
            if end > chunk.len() {
                return None;
            }
            let mut units = Vec::with_capacity(char_len);
            for pair in chunk[pos..end].chunks_exact(2) {
                units.push(u16::from_le_bytes([pair[0], pair[1]]));
            }
            out.push(String::from_utf16_lossy(&units));
        }
    }

    Some(out)
}

fn parse_resource_map(chunk: &[u8], header_size: usize) -> Vec<u32> {
    if header_size >= chunk.len() {
        return Vec::new();
    }
    chunk[header_size..]
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn get_string(pool: &[String], idx: i32) -> Option<&str> {
    if idx < 0 {
        return None;
    }
    pool.get(idx as usize).map(String::as_str)
}

fn resolve_attr_name<'a>(pool: &'a [String], res_map: &[u32], name_idx: i32) -> &'a str {
    if let Some(name) = get_string(pool, name_idx).filter(|s| !s.is_empty()) {
        return name;
    }
    if name_idx >= 0 {
        if let Some(&res_id) = res_map.get(name_idx as usize) {
            return match res_id {
                ATTR_RES_NAME => "name",
                ATTR_RES_DEBUGGABLE => "debuggable",
                ATTR_RES_MIN_SDK => "minSdkVersion",
                ATTR_RES_VERSION_CODE => "versionCode",
                ATTR_RES_VERSION_NAME => "versionName",
                ATTR_RES_TARGET_SDK => "targetSdkVersion",
                _ => "",
            };
        }
    }
    ""
}

fn attr_as_str(pool: &[String], raw_value: i32, data_type: u8, data: u32) -> Option<&str> {
    if let Some(s) = get_string(pool, raw_value).filter(|s| !s.is_empty()) {
        return Some(s);
    }
    if data_type == TYPE_STRING {
        return get_string(pool, data as i32).filter(|s| !s.is_empty());
    }
    None
}

fn attr_as_i64(pool: &[String], raw_value: i32, data_type: u8, data: u32) -> Option<i64> {
    match data_type {
        TYPE_INT_DEC => Some(i64::from(data as i32)),
        TYPE_INT_HEX => Some(i64::from(data)),
        TYPE_STRING => {
            attr_as_str(pool, raw_value, data_type, data).and_then(|s| s.trim().parse::<i64>().ok())
        }
        _ => get_string(pool, raw_value).and_then(|s| s.trim().parse::<i64>().ok()),
    }
}

fn attr_as_bool(pool: &[String], raw_value: i32, data_type: u8, data: u32) -> Option<bool> {
    match data_type {
        TYPE_INT_BOOLEAN | TYPE_INT_DEC | TYPE_INT_HEX => Some(data != 0),
        TYPE_STRING => attr_as_str(pool, raw_value, data_type, data).and_then(|s| {
            match s.trim().to_ascii_lowercase().as_str() {
                "true" | "1" => Some(true),
                "false" | "0" => Some(false),
                _ => None,
            }
        }),
        _ => None,
    }
}

/// Pure-Rust decoder for Android Binary XML (`AndroidManifest.xml`) inside an `.apk`.
/// Returns `None` gracefully on plain-text XML, truncated, or malformed inputs.
pub fn parse_apk_manifest_axml(bytes: &[u8]) -> Option<ManifestInfo> {
    if bytes.len() < 8 || bytes.starts_with(b"<") {
        return None;
    }
    let root_type = read_u16(bytes, 0)?;
    let root_header_size = read_u16(bytes, 2)? as usize;
    let root_chunk_size = read_u32(bytes, 4)? as usize;

    if root_type != RES_XML_TYPE || root_header_size < 8 || root_header_size > bytes.len() {
        return None;
    }

    let limit = root_chunk_size.min(bytes.len());
    let mut pos = root_header_size;
    let mut string_pool: Vec<String> = Vec::new();
    let mut resource_map: Vec<u32> = Vec::new();
    let mut info = ManifestInfo::default();
    let mut perms = BTreeSet::new();
    let mut saw_element = false;

    while pos + 8 <= limit {
        let chunk_type = read_u16(bytes, pos)?;
        let header_size = read_u16(bytes, pos + 2)? as usize;
        let chunk_size = read_u32(bytes, pos + 4)? as usize;

        if chunk_size < 8 || header_size < 8 || header_size > chunk_size {
            break;
        }
        let chunk_end = pos.checked_add(chunk_size)?;
        if chunk_end > limit {
            break;
        }
        let chunk = &bytes[pos..chunk_end];

        match chunk_type {
            RES_STRING_POOL_TYPE => {
                if let Some(pool) = parse_string_pool(chunk, header_size) {
                    string_pool = pool;
                }
            }
            RES_XML_RESOURCE_MAP_TYPE => {
                resource_map = parse_resource_map(chunk, header_size);
            }
            RES_XML_START_ELEMENT_TYPE if chunk.len() >= header_size + 20 => {
                let body = &chunk[header_size..];
                let elem_name_idx = read_i32(body, 4).unwrap_or(-1);
                let attr_start = read_u16(body, 8).unwrap_or(20) as usize;
                let attr_size = read_u16(body, 10).unwrap_or(20) as usize;
                let attr_count = read_u16(body, 12).unwrap_or(0) as usize;

                if let Some(elem_name) = get_string(&string_pool, elem_name_idx) {
                    saw_element = true;
                    if attr_size >= 20 {
                        for i in 0..attr_count {
                            let Some(aoff) = i
                                .checked_mul(attr_size)
                                .and_then(|d| attr_start.checked_add(d))
                            else {
                                break;
                            };
                            if aoff + 20 > body.len() {
                                break;
                            }
                            let attr_name_idx = read_i32(body, aoff + 4).unwrap_or(-1);
                            let raw_value = read_i32(body, aoff + 8).unwrap_or(-1);
                            let data_type = body[aoff + 15];
                            let data = read_u32(body, aoff + 16).unwrap_or(0);
                            let attr_name =
                                resolve_attr_name(&string_pool, &resource_map, attr_name_idx);

                            match elem_name {
                                "manifest" => match attr_name {
                                    "package" => {
                                        if let Some(v) =
                                            attr_as_str(&string_pool, raw_value, data_type, data)
                                        {
                                            info.package_name = Some(v.trim().to_string());
                                        }
                                    }
                                    "versionCode" => {
                                        if let Some(v) =
                                            attr_as_i64(&string_pool, raw_value, data_type, data)
                                        {
                                            info.version_code = Some(v);
                                        }
                                    }
                                    "versionName" => {
                                        if let Some(v) =
                                            attr_as_str(&string_pool, raw_value, data_type, data)
                                        {
                                            info.version_name = Some(v.trim().to_string());
                                        }
                                    }
                                    _ => {}
                                },
                                "uses-sdk" => match attr_name {
                                    "minSdkVersion" => {
                                        if let Some(v) =
                                            attr_as_i64(&string_pool, raw_value, data_type, data)
                                                .and_then(|n| u32::try_from(n).ok())
                                        {
                                            info.min_sdk = Some(v);
                                        }
                                    }
                                    "targetSdkVersion" => {
                                        if let Some(v) =
                                            attr_as_i64(&string_pool, raw_value, data_type, data)
                                                .and_then(|n| u32::try_from(n).ok())
                                        {
                                            info.target_sdk = Some(v);
                                        }
                                    }
                                    _ => {}
                                },
                                "application" if attr_name == "debuggable" => {
                                    if let Some(v) =
                                        attr_as_bool(&string_pool, raw_value, data_type, data)
                                    {
                                        info.debuggable = v;
                                    }
                                }
                                "uses-permission" | "uses-permission-sdk-23"
                                    if attr_name == "name" =>
                                {
                                    if let Some(v) =
                                        attr_as_str(&string_pool, raw_value, data_type, data)
                                    {
                                        perms.insert(v.trim().to_string());
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        pos = chunk_end;
    }

    if !saw_element {
        return None;
    }

    info.permissions = perms.into_iter().collect();
    if info.package_name.is_none()
        && info.version_code.is_none()
        && info.target_sdk.is_none()
        && !info.debuggable
        && info.permissions.is_empty()
    {
        return None;
    }
    Some(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_string_pool_chunk(strings: &[&str], utf8: bool) -> Vec<u8> {
        let mut data = Vec::new();
        let mut offsets = Vec::new();
        for s in strings {
            offsets.push(data.len() as u32);
            if utf8 {
                let utf16_len = s.encode_utf16().count() as u8;
                let byte_len = s.len() as u8;
                data.push(utf16_len);
                data.push(byte_len);
                data.extend_from_slice(s.as_bytes());
                data.push(0);
            } else {
                let units: Vec<u16> = s.encode_utf16().collect();
                data.extend_from_slice(&(units.len() as u16).to_le_bytes());
                for u in units {
                    data.extend_from_slice(&u.to_le_bytes());
                }
                data.extend_from_slice(&0u16.to_le_bytes());
            }
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }

        let header_size: u16 = 28;
        let strings_start: u32 = u32::from(header_size) + (strings.len() as u32) * 4;
        let chunk_size: u32 = strings_start + data.len() as u32;
        let flags: u32 = if utf8 { UTF8_FLAG } else { 0 };

        let mut chunk = Vec::new();
        chunk.extend_from_slice(&RES_STRING_POOL_TYPE.to_le_bytes());
        chunk.extend_from_slice(&header_size.to_le_bytes());
        chunk.extend_from_slice(&chunk_size.to_le_bytes());
        chunk.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // style_count
        chunk.extend_from_slice(&flags.to_le_bytes());
        chunk.extend_from_slice(&strings_start.to_le_bytes());
        chunk.extend_from_slice(&0u32.to_le_bytes()); // styles_start
        for off in offsets {
            chunk.extend_from_slice(&off.to_le_bytes());
        }
        chunk.extend_from_slice(&data);
        chunk
    }

    fn build_start_element(name_idx: i32, attrs: &[(i32, i32, u8, u32)]) -> Vec<u8> {
        let header_size: u16 = 16;
        let body_len = 20 + attrs.len() * 20;
        let chunk_size: u32 = u32::from(header_size) + body_len as u32;

        let mut chunk = Vec::new();
        chunk.extend_from_slice(&RES_XML_START_ELEMENT_TYPE.to_le_bytes());
        chunk.extend_from_slice(&header_size.to_le_bytes());
        chunk.extend_from_slice(&chunk_size.to_le_bytes());
        chunk.extend_from_slice(&1u32.to_le_bytes()); // line_number
        chunk.extend_from_slice(&(-1i32).to_le_bytes()); // comment

        chunk.extend_from_slice(&(-1i32).to_le_bytes()); // ns
        chunk.extend_from_slice(&name_idx.to_le_bytes());
        chunk.extend_from_slice(&20u16.to_le_bytes()); // attr_start
        chunk.extend_from_slice(&20u16.to_le_bytes()); // attr_size
        chunk.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        chunk.extend_from_slice(&0u16.to_le_bytes()); // id_index
        chunk.extend_from_slice(&0u16.to_le_bytes()); // class_index
        chunk.extend_from_slice(&0u16.to_le_bytes()); // style_index

        for &(attr_name, raw_val, dtype, data) in attrs {
            chunk.extend_from_slice(&(-1i32).to_le_bytes()); // attr_ns
            chunk.extend_from_slice(&attr_name.to_le_bytes());
            chunk.extend_from_slice(&raw_val.to_le_bytes());
            chunk.extend_from_slice(&8u16.to_le_bytes()); // typed value size
            chunk.push(0); // res0
            chunk.push(dtype);
            chunk.extend_from_slice(&data.to_le_bytes());
        }
        chunk
    }

    fn wrap_xml(chunks: &[Vec<u8>]) -> Vec<u8> {
        let body_len: usize = chunks.iter().map(Vec::len).sum();
        let total_len: u32 = 8 + body_len as u32;
        let mut out = Vec::with_capacity(total_len as usize);
        out.extend_from_slice(&RES_XML_TYPE.to_le_bytes());
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&total_len.to_le_bytes());
        for c in chunks {
            out.extend_from_slice(c);
        }
        out
    }

    #[test]
    fn decodes_utf8_and_utf16_axml_manifests() {
        let strings = [
            "manifest",                  // 0
            "package",                   // 1
            "com.playship.sample",       // 2
            "versionCode",               // 3
            "versionName",               // 4
            "2.0.1",                     // 5
            "uses-sdk",                  // 6
            "minSdkVersion",             // 7
            "targetSdkVersion",          // 8
            "application",               // 9
            "debuggable",                // 10
            "uses-permission",           // 11
            "name",                      // 12
            "android.permission.CAMERA", // 13
        ];

        for utf8 in [true, false] {
            let pool = build_string_pool_chunk(&strings, utf8);
            let manifest_el = build_start_element(
                0,
                &[
                    (1, 2, TYPE_STRING, 2),
                    (3, -1, TYPE_INT_DEC, 201),
                    (4, 5, TYPE_STRING, 5),
                ],
            );
            let sdk_el =
                build_start_element(6, &[(7, -1, TYPE_INT_DEC, 26), (8, -1, TYPE_INT_DEC, 35)]);
            let app_el = build_start_element(9, &[(10, -1, TYPE_INT_BOOLEAN, 1)]);
            let perm_el = build_start_element(11, &[(12, 13, TYPE_STRING, 13)]);

            let axml = wrap_xml(&[pool, manifest_el, sdk_el, app_el, perm_el]);
            let parsed = parse_apk_manifest_axml(&axml).expect("should parse binary AXML");
            assert_eq!(parsed.package_name.as_deref(), Some("com.playship.sample"));
            assert_eq!(parsed.version_code, Some(201));
            assert_eq!(parsed.version_name.as_deref(), Some("2.0.1"));
            assert_eq!(parsed.min_sdk, Some(26));
            assert_eq!(parsed.target_sdk, Some(35));
            assert!(parsed.debuggable);
            assert_eq!(
                parsed.permissions,
                vec!["android.permission.CAMERA".to_string()]
            );
        }
    }

    #[test]
    fn rejects_invalid_axml_gracefully() {
        assert!(parse_apk_manifest_axml(b"").is_none());
        assert!(parse_apk_manifest_axml(b"<manifest/>").is_none());
        assert!(
            parse_apk_manifest_axml(&[0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]).is_none()
        );
    }
}
