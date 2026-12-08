use std::fmt::Write as _;
use std::io::{Read, Seek, SeekFrom};

use sha2::{Digest, Sha256};

const OID_PKCS7_SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];

/// Normalizes a SHA-256 certificate fingerprint into uppercase colon-separated `XX:XX:...:XX` form.
pub fn normalize_sha256_fingerprint(raw: &str) -> Option<String> {
    let mut trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("sha256:") {
        trimmed = trimmed[7..].trim();
    } else if lower.starts_with("sha-256:") {
        trimmed = trimmed[8..].trim();
    }
    let hex: String = trimmed
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' ' | '\t' | '\r' | '\n'))
        .collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let upper = hex.to_ascii_uppercase();
    let mut formatted = String::with_capacity(95);
    for (idx, chunk) in upper.as_bytes().chunks_exact(2).enumerate() {
        if idx > 0 {
            formatted.push(':');
        }
        formatted.push(chunk[0] as char);
        formatted.push(chunk[1] as char);
    }
    Some(formatted)
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
}

fn parse_der_tlv(input: &[u8]) -> Option<(DerTlv<'_>, &[u8])> {
    let first_tag = *input.first()?;
    let mut pos = 1usize;
    if (first_tag & 0x1F) == 0x1F {
        loop {
            let b = *input.get(pos)?;
            pos += 1;
            if b & 0x80 == 0 {
                break;
            }
            if pos > 8 {
                return None;
            }
        }
    }
    let len_byte = *input.get(pos)?;
    pos += 1;
    let len: usize = if len_byte < 0x80 {
        usize::from(len_byte)
    } else if len_byte == 0x80 {
        return None;
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let mut acc: usize = 0;
        for _ in 0..num_octets {
            let b = *input.get(pos)?;
            pos += 1;
            acc = (acc << 8) | usize::from(b);
        }
        acc
    };

    let end = pos.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((
        DerTlv {
            tag: first_tag,
            full: &input[..end],
            value: &input[pos..end],
        },
        &input[end..],
    ))
}

fn extract_cert_serial_and_issuer(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (cert_seq, _) = parse_der_tlv(cert_der)?;
    if cert_seq.tag != 0x30 {
        return None;
    }
    let (tbs, _) = parse_der_tlv(cert_seq.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut cursor = tbs.value;
    let (first, rest) = parse_der_tlv(cursor)?;
    let serial = if first.tag == 0xA0 {
        let (s, after_s) = parse_der_tlv(rest)?;
        cursor = after_s;
        s
    } else {
        cursor = rest;
        first
    };
    if serial.tag != 0x02 {
        return None;
    }
    let (sig_alg, rest) = parse_der_tlv(cursor)?;
    if sig_alg.tag != 0x30 {
        return None;
    }
    let (issuer, _) = parse_der_tlv(rest)?;
    if issuer.tag != 0x30 {
        return None;
    }
    Some((serial.full, issuer.full))
}

fn extract_first_signer_issuer_and_serial(signer_infos_val: &[u8]) -> Option<(&[u8], &[u8])> {
    let (signer_info, _) = parse_der_tlv(signer_infos_val)?;
    if signer_info.tag != 0x30 {
        return None;
    }
    let (version, rest) = parse_der_tlv(signer_info.value)?;
    if version.tag != 0x02 {
        return None;
    }
    let (sid, _) = parse_der_tlv(rest)?;
    if sid.tag != 0x30 {
        return None;
    }
    let (issuer, rest) = parse_der_tlv(sid.value)?;
    let (serial, _) = parse_der_tlv(rest)?;
    if issuer.tag != 0x30 || serial.tag != 0x02 {
        return None;
    }
    Some((serial.full, issuer.full))
}

fn extract_pkcs7_signing_cert_der(bytes: &[u8]) -> Option<&[u8]> {
    let (content_info, _) = parse_der_tlv(bytes)?;
    if content_info.tag != 0x30 {
        return None;
    }
    let (oid, rest) = parse_der_tlv(content_info.value)?;
    if oid.tag != 0x06 || oid.value != OID_PKCS7_SIGNED_DATA {
        return None;
    }
    let (explicit_0, _) = parse_der_tlv(rest)?;
    if explicit_0.tag != 0xA0 {
        return None;
    }
    let (signed_data, _) = parse_der_tlv(explicit_0.value)?;
    if signed_data.tag != 0x30 {
        return None;
    }

    let (version, rest) = parse_der_tlv(signed_data.value)?;
    if version.tag != 0x02 {
        return None;
    }
    let (digest_algs, rest) = parse_der_tlv(rest)?;
    if digest_algs.tag != 0x31 {
        return None;
    }
    let (encap_content, mut rest) = parse_der_tlv(rest)?;
    if encap_content.tag != 0x30 {
        return None;
    }

    let mut certs: Vec<&[u8]> = Vec::new();
    let mut signer_infos_val: Option<&[u8]> = None;
    while !rest.is_empty() {
        let (tlv, next) = parse_der_tlv(rest)?;
        rest = next;
        match tlv.tag {
            0xA0 => {
                let mut cert_cur = tlv.value;
                while !cert_cur.is_empty() {
                    let (cert_tlv, next_cert) = parse_der_tlv(cert_cur)?;
                    cert_cur = next_cert;
                    if cert_tlv.tag == 0x30 {
                        certs.push(cert_tlv.full);
                    }
                }
            }
            0xA1 => {}
            0x31 => {
                signer_infos_val = Some(tlv.value);
                break;
            }
            _ => {}
        }
    }

    if certs.is_empty() {
        return None;
    }
    if certs.len() == 1 {
        return Some(certs[0]);
    }
    if let Some(si_val) = signer_infos_val {
        if let Some((target_serial, target_issuer)) = extract_first_signer_issuer_and_serial(si_val)
        {
            for &cert in &certs {
                if let Some((cert_serial, cert_issuer)) = extract_cert_serial_and_issuer(cert) {
                    if cert_serial == target_serial && cert_issuer == target_issuer {
                        return Some(cert);
                    }
                }
            }
        }
    }
    Some(certs[0])
}

/// Extracts the signing certificate from a PKCS#7 (`META-INF/*.RSA` / `.DSA` / `.EC`)
/// signature block and returns its SHA-256 fingerprint as uppercase `XX:XX:...:XX`.
pub fn extract_upload_key_sha256_from_pkcs7(bytes: &[u8]) -> Option<String> {
    let cert_der = extract_pkcs7_signing_cert_der(bytes)?;
    let digest = Sha256::digest(cert_der);
    let mut out = String::with_capacity(95);
    for (idx, byte) in digest.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        let _ = write!(out, "{byte:02X}");
    }
    Some(out)
}

/// Detects whether a seekable `.apk` file contains an APK Signature Scheme v2/v3 block
/// (`"APK Sig Block 42"`) immediately preceding the ZIP Central Directory.
pub fn has_apk_v2_signing_block<R: Read + Seek>(reader: &mut R) -> bool {
    let Ok(file_len) = reader.seek(SeekFrom::End(0)) else {
        return false;
    };
    if file_len < 54 {
        return false;
    }
    // Search tail (max EOCD comment 65535 + 22 bytes)
    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    if reader.seek(SeekFrom::Start(tail_start)).is_err() {
        return false;
    }
    let mut tail = vec![0u8; tail_len];
    if reader.read_exact(&mut tail).is_err() {
        return false;
    }

    // Scan backwards for ZIP EOCD signature
    let mut eocd_rel = None;
    for i in (0..=tail_len.saturating_sub(22)).rev() {
        if tail[i..i + 4] == ZIP_EOCD_SIG {
            let comment_len = u16::from_le_bytes([tail[i + 20], tail[i + 21]]) as usize;
            if i + 22 + comment_len == tail_len {
                eocd_rel = Some(i);
                break;
            }
        }
    }
    let Some(eocd_idx) = eocd_rel else {
        return false;
    };

    let cd_offset = u64::from(u32::from_le_bytes([
        tail[eocd_idx + 16],
        tail[eocd_idx + 17],
        tail[eocd_idx + 18],
        tail[eocd_idx + 19],
    ]));
    if cd_offset < 32 || cd_offset > file_len {
        return false;
    }

    // Footer before CD: [u64 size_of_block][16 bytes "APK Sig Block 42"]
    if reader.seek(SeekFrom::Start(cd_offset - 24)).is_err() {
        return false;
    }
    let mut footer = [0u8; 24];
    if reader.read_exact(&mut footer).is_err() {
        return false;
    }
    if &footer[8..24] != APK_SIG_BLOCK_MAGIC {
        return false;
    }

    let size_of_block = u64::from_le_bytes(footer[0..8].try_into().unwrap_or([0; 8]));
    if size_of_block < 24 || size_of_block + 8 > cd_offset {
        return false;
    }
    let block_start = cd_offset - size_of_block - 8;
    if reader.seek(SeekFrom::Start(block_start)).is_err() {
        return false;
    }
    let mut leading_size_bytes = [0u8; 8];
    if reader.read_exact(&mut leading_size_bytes).is_err() {
        return false;
    }
    u64::from_le_bytes(leading_size_bytes) == size_of_block
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_sha256_fingerprints() {
        let raw = "sha256:aa-bb-cc-dd-ee-ff-00-11-22-33-44-55-66-77-88-99-aa-bb-cc-dd-ee-ff-00-11-22-33-44-55-66-77-88-99";
        let norm = normalize_sha256_fingerprint(raw).expect("valid sha256");
        assert_eq!(
            norm,
            "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
        );
        assert!(normalize_sha256_fingerprint("too-short").is_none());
        assert!(normalize_sha256_fingerprint("").is_none());
    }
}
