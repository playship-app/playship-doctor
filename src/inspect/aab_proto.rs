use std::collections::BTreeSet;

use crate::inspect::ManifestInfo;

const MAX_PROTO_DEPTH: usize = 32;

struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    fn read_varint(&mut self) -> Option<u64> {
        let mut result: u64 = 0;
        let mut shift: u32 = 0;
        while shift < 64 {
            let b = *self.data.get(self.pos)?;
            self.pos += 1;
            result |= u64::from(b & 0x7f) << shift;
            if b & 0x80 == 0 {
                return Some(result);
            }
            shift += 7;
        }
        None
    }

    fn read_tag(&mut self) -> Option<(u32, u8)> {
        let raw = self.read_varint()?;
        let wire_type = (raw & 0x07) as u8;
        let field_num = u32::try_from(raw >> 3).ok()?;
        if field_num == 0 {
            return None;
        }
        Some((field_num, wire_type))
    }

    fn read_bytes(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.read_varint()?).ok()?;
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Some(slice)
    }

    fn read_str(&mut self) -> Option<&'a str> {
        std::str::from_utf8(self.read_bytes()?).ok()
    }

    fn skip_field(&mut self, wire_type: u8) -> Option<()> {
        match wire_type {
            0 => {
                self.read_varint()?;
                Some(())
            }
            1 => {
                let end = self.pos.checked_add(8)?;
                if end > self.data.len() {
                    return None;
                }
                self.pos = end;
                Some(())
            }
            2 => {
                self.read_bytes()?;
                Some(())
            }
            5 => {
                let end = self.pos.checked_add(4)?;
                if end > self.data.len() {
                    return None;
                }
                self.pos = end;
                Some(())
            }
            _ => None,
        }
    }
}

#[derive(Default)]
struct ParsedAttr<'a> {
    name: &'a str,
    str_value: Option<&'a str>,
    int_value: Option<i64>,
    bool_value: Option<bool>,
}

fn parse_primitive(bytes: &[u8]) -> (Option<i64>, Option<bool>) {
    let mut r = ProtoReader::new(bytes);
    let mut int_val = None;
    let mut bool_val = None;
    while !r.is_eof() {
        let Some((field, wt)) = r.read_tag() else {
            break;
        };
        match (field, wt) {
            (4, 0) => {
                if let Some(v) = r.read_varint() {
                    int_val = Some(v as i32 as i64);
                }
            }
            (5, 0) => {
                if let Some(v) = r.read_varint() {
                    int_val = Some(v as u32 as i64);
                }
            }
            (6, 0) => {
                if let Some(v) = r.read_varint() {
                    bool_val = Some(v != 0);
                }
            }
            _ => {
                if r.skip_field(wt).is_none() {
                    break;
                }
            }
        }
    }
    (int_val, bool_val)
}

fn parse_item(bytes: &[u8]) -> (Option<&str>, Option<i64>, Option<bool>) {
    let mut r = ProtoReader::new(bytes);
    let mut str_val = None;
    let mut int_val = None;
    let mut bool_val = None;
    while !r.is_eof() {
        let Some((field, wt)) = r.read_tag() else {
            break;
        };
        match (field, wt) {
            // Item.str = field 2 (String { value = field 1 })
            (2, 2) => {
                if let Some(sub) = r.read_bytes() {
                    let mut sr = ProtoReader::new(sub);
                    while !sr.is_eof() {
                        let Some((sf, swt)) = sr.read_tag() else {
                            break;
                        };
                        if sf == 1 && swt == 2 {
                            str_val = sr.read_str();
                        } else if sr.skip_field(swt).is_none() {
                            break;
                        }
                    }
                }
            }
            // Item.prim = field 5 (Primitive)
            (5, 2) => {
                if let Some(sub) = r.read_bytes() {
                    let (i, b) = parse_primitive(sub);
                    int_val = i;
                    bool_val = b;
                }
            }
            _ => {
                if r.skip_field(wt).is_none() {
                    break;
                }
            }
        }
    }
    (str_val, int_val, bool_val)
}

fn parse_xml_attribute<'a>(bytes: &'a [u8]) -> Option<ParsedAttr<'a>> {
    let mut r = ProtoReader::new(bytes);
    let mut attr = ParsedAttr::default();
    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            (2, 2) => attr.name = r.read_str()?,
            (3, 2) => {
                let s = r.read_str()?;
                if !s.is_empty() {
                    attr.str_value = Some(s);
                }
            }
            (5, 2) => {
                let sub = r.read_bytes()?;
                let (s, i, b) = parse_item(sub);
                if attr.str_value.is_none() {
                    attr.str_value = s;
                }
                if i.is_some() {
                    attr.int_value = i;
                }
                if b.is_some() {
                    attr.bool_value = b;
                }
            }
            _ => r.skip_field(wt)?,
        }
    }
    Some(attr)
}

impl ParsedAttr<'_> {
    fn as_i64(&self) -> Option<i64> {
        self.int_value
            .or_else(|| self.str_value.and_then(|s| s.trim().parse::<i64>().ok()))
    }

    fn as_u32(&self) -> Option<u32> {
        self.as_i64().and_then(|v| u32::try_from(v).ok())
    }

    fn as_bool(&self) -> Option<bool> {
        self.bool_value
            .or_else(|| self.int_value.map(|v| v != 0))
            .or_else(|| {
                self.str_value
                    .and_then(|s| match s.trim().to_ascii_lowercase().as_str() {
                        "true" | "1" => Some(true),
                        "false" | "0" => Some(false),
                        _ => None,
                    })
            })
    }
}

fn parse_xml_element(
    bytes: &[u8],
    depth: usize,
    out: &mut ManifestInfo,
    perms: &mut BTreeSet<String>,
) -> Option<()> {
    if depth > MAX_PROTO_DEPTH {
        return None;
    }
    let mut r = ProtoReader::new(bytes);
    let mut elem_name: &str = "";
    let mut attrs: Vec<&[u8]> = Vec::new();
    let mut children: Vec<&[u8]> = Vec::new();

    while !r.is_eof() {
        let (field, wt) = r.read_tag()?;
        match (field, wt) {
            (3, 2) => elem_name = r.read_str()?,
            (4, 2) => attrs.push(r.read_bytes()?),
            (5, 2) => children.push(r.read_bytes()?),
            _ => r.skip_field(wt)?,
        }
    }

    match elem_name {
        "manifest" => {
            for raw_attr in attrs {
                if let Some(attr) = parse_xml_attribute(raw_attr) {
                    match attr.name {
                        "package" => {
                            if let Some(v) = attr.str_value.filter(|s| !s.trim().is_empty()) {
                                out.package_name = Some(v.trim().to_string());
                            }
                        }
                        "versionCode" => {
                            if let Some(v) = attr.as_i64() {
                                out.version_code = Some(v);
                            }
                        }
                        "versionName" => {
                            if let Some(v) = attr.str_value.filter(|s| !s.trim().is_empty()) {
                                out.version_name = Some(v.trim().to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        "uses-sdk" => {
            for raw_attr in attrs {
                if let Some(attr) = parse_xml_attribute(raw_attr) {
                    match attr.name {
                        "minSdkVersion" => {
                            if let Some(v) = attr.as_u32() {
                                out.min_sdk = Some(v);
                            }
                        }
                        "targetSdkVersion" => {
                            if let Some(v) = attr.as_u32() {
                                out.target_sdk = Some(v);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        "application" => {
            for raw_attr in attrs {
                if let Some(attr) = parse_xml_attribute(raw_attr) {
                    if attr.name == "debuggable" {
                        if let Some(v) = attr.as_bool() {
                            out.debuggable = v;
                        }
                    }
                }
            }
        }
        "uses-permission" | "uses-permission-sdk-23" => {
            for raw_attr in attrs {
                if let Some(attr) = parse_xml_attribute(raw_attr) {
                    if attr.name == "name" {
                        if let Some(v) = attr.str_value.filter(|s| !s.trim().is_empty()) {
                            perms.insert(v.trim().to_string());
                        }
                    }
                }
            }
        }
        _ => {}
    }

    for child_node in children {
        parse_xml_node(child_node, depth + 1, out, perms);
    }

    Some(())
}

fn parse_xml_node(
    bytes: &[u8],
    depth: usize,
    out: &mut ManifestInfo,
    perms: &mut BTreeSet<String>,
) -> bool {
    if depth > MAX_PROTO_DEPTH {
        return false;
    }
    let mut r = ProtoReader::new(bytes);
    let mut saw_element = false;
    while !r.is_eof() {
        let Some((field, wt)) = r.read_tag() else {
            return false;
        };
        match (field, wt) {
            (1, 2) => {
                let Some(elem_bytes) = r.read_bytes() else {
                    return false;
                };
                if parse_xml_element(elem_bytes, depth + 1, out, perms).is_some() {
                    saw_element = true;
                }
            }
            _ => {
                if r.skip_field(wt).is_none() {
                    return false;
                }
            }
        }
    }
    saw_element
}

/// Pure-Rust decoder for `base/manifest/AndroidManifest.xml` stored in `aapt2` protobuf
/// (`aapt.pb.XmlNode`) format inside an Android App Bundle (`.aab`).
/// Returns `None` gracefully on plain-text XML, truncated, or malformed inputs.
pub fn parse_aab_manifest_proto(bytes: &[u8]) -> Option<ManifestInfo> {
    if bytes.is_empty() || bytes.starts_with(b"<") {
        return None;
    }
    let mut info = ManifestInfo::default();
    let mut perms = BTreeSet::new();
    let ok = parse_xml_node(bytes, 0, &mut info, &mut perms);
    if !ok {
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

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_len_field(field: u32, payload: &[u8], out: &mut Vec<u8>) {
        encode_varint((u64::from(field) << 3) | 2, out);
        encode_varint(payload.len() as u64, out);
        out.extend_from_slice(payload);
    }

    fn encode_varint_field(field: u32, value: u64, out: &mut Vec<u8>) {
        encode_varint(u64::from(field) << 3, out);
        encode_varint(value, out);
    }

    fn make_attr_str(name: &str, value: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        encode_len_field(2, name.as_bytes(), &mut buf);
        encode_len_field(3, value.as_bytes(), &mut buf);
        buf
    }

    fn make_attr_int(name: &str, value: u64) -> Vec<u8> {
        let mut prim = Vec::new();
        encode_varint_field(4, value, &mut prim);
        let mut item = Vec::new();
        encode_len_field(5, &prim, &mut item);
        let mut attr = Vec::new();
        encode_len_field(2, name.as_bytes(), &mut attr);
        encode_len_field(5, &item, &mut attr);
        attr
    }

    fn make_attr_bool(name: &str, value: bool) -> Vec<u8> {
        let mut prim = Vec::new();
        encode_varint_field(6, u64::from(value), &mut prim);
        let mut item = Vec::new();
        encode_len_field(5, &prim, &mut item);
        let mut attr = Vec::new();
        encode_len_field(2, name.as_bytes(), &mut attr);
        encode_len_field(5, &item, &mut attr);
        attr
    }

    fn make_node(name: &str, attrs: &[Vec<u8>], children: &[Vec<u8>]) -> Vec<u8> {
        let mut elem = Vec::new();
        encode_len_field(3, name.as_bytes(), &mut elem);
        for a in attrs {
            encode_len_field(4, a, &mut elem);
        }
        for c in children {
            encode_len_field(5, c, &mut elem);
        }
        let mut node = Vec::new();
        encode_len_field(1, &elem, &mut node);
        node
    }

    #[test]
    fn decodes_aapt2_proto_manifest_fields() {
        let uses_sdk = make_node(
            "uses-sdk",
            &[
                make_attr_int("minSdkVersion", 24),
                make_attr_int("targetSdkVersion", 35),
            ],
            &[],
        );
        let app = make_node("application", &[make_attr_bool("debuggable", true)], &[]);
        let perm = make_node(
            "uses-permission",
            &[make_attr_str("name", "android.permission.INTERNET")],
            &[],
        );
        let root = make_node(
            "manifest",
            &[
                make_attr_str("package", "com.example.demo"),
                make_attr_int("versionCode", 42),
                make_attr_str("versionName", "1.2.0"),
            ],
            &[uses_sdk, app, perm],
        );

        let parsed = parse_aab_manifest_proto(&root).expect("should parse proto manifest");
        assert_eq!(parsed.package_name.as_deref(), Some("com.example.demo"));
        assert_eq!(parsed.version_code, Some(42));
        assert_eq!(parsed.version_name.as_deref(), Some("1.2.0"));
        assert_eq!(parsed.min_sdk, Some(24));
        assert_eq!(parsed.target_sdk, Some(35));
        assert!(parsed.debuggable);
        assert_eq!(
            parsed.permissions,
            vec!["android.permission.INTERNET".to_string()]
        );
    }

    #[test]
    fn rejects_plain_xml_and_empty_input() {
        assert!(parse_aab_manifest_proto(b"").is_none());
        assert!(parse_aab_manifest_proto(b"<manifest/>").is_none());
        assert!(parse_aab_manifest_proto(&[0xff, 0xff, 0xff]).is_none());
    }
}
