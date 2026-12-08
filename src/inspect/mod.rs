pub mod aab_proto;
pub mod apk_axml;
pub mod elf16k;
pub mod pkcs7;

use std::collections::BTreeSet;
use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};
use zip::ZipArchive;

use crate::inspect::aab_proto::parse_aab_manifest_proto;
use crate::inspect::apk_axml::parse_apk_manifest_axml;
use crate::inspect::elf16k::{
    extract_abi_from_entry, is_64bit_native_so_entry, reader_has_unaligned_16kb_pt_load,
};
use crate::inspect::pkcs7::{extract_upload_key_sha256_from_pkcs7, has_apk_v2_signing_block};

const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SIGNING_CERT_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArtifactKind {
    Aab,
    Apk,
}

impl fmt::Display for ArtifactKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ArtifactKind::Aab => write!(f, "AAB"),
            ArtifactKind::Apk => write!(f, "APK"),
        }
    }
}

/// Parsed manifest truth values from either `.aab` (aapt2 protobuf) or `.apk` (Binary AXML).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_code: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sdk: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sdk: Option<u32>,
    #[serde(default)]
    pub debuggable: bool,
    #[serde(default)]
    pub permissions: Vec<String>,
}

/// Complete offline inspection result for a single `.aab` or `.apk` artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactInspection {
    pub path: String,
    pub kind: ArtifactKind,
    pub size_bytes: u64,
    pub is_signed: bool,
    pub has_v2_signing_block: bool,
    pub signing_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload_key_sha256: Option<String>,
    pub abis: Vec<String>,
    pub has_manifest: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<ManifestInfo>,
    pub has_embedded_mapping: bool,
    pub has_embedded_native_symbols: bool,
    pub unaligned_16kb_libs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InspectError {
    NotFound(String),
    IoError { path: String, detail: String },
    InvalidArchive { path: String, detail: String },
}

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InspectError::NotFound(p) => write!(f, "Artifact file not found: {p}"),
            InspectError::IoError { path, detail } => {
                write!(f, "Failed to read artifact '{path}': {detail}")
            }
            InspectError::InvalidArchive { path, detail } => {
                write!(f, "Invalid ZIP/AAB/APK archive '{path}': {detail}")
            }
        }
    }
}

impl std::error::Error for InspectError {}

fn is_signing_entry(entry_name: &str) -> bool {
    let Some(rest) = entry_name.strip_prefix("META-INF/") else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') {
        return false;
    }
    let upper = rest.to_ascii_uppercase();
    upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC")
}

/// Inspects an `.aab` or `.apk` file completely offline using pure-Rust decoders.
pub fn inspect_artifact(path: &Path) -> Result<ArtifactInspection, InspectError> {
    let path_str = path.display().to_string();
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(InspectError::NotFound(path_str));
        }
        Err(err) => {
            return Err(InspectError::IoError {
                path: path_str,
                detail: err.to_string(),
            });
        }
    };

    let metadata = file.metadata().map_err(|err| InspectError::IoError {
        path: path_str.clone(),
        detail: err.to_string(),
    })?;

    let has_v2_signing_block = has_apk_v2_signing_block(&mut file);
    file.seek(SeekFrom::Start(0))
        .map_err(|err| InspectError::IoError {
            path: path_str.clone(),
            detail: err.to_string(),
        })?;

    let mut archive = ZipArchive::new(file).map_err(|err| InspectError::InvalidArchive {
        path: path_str.clone(),
        detail: err.to_string(),
    })?;

    let mut signing_files = BTreeSet::new();
    let mut upload_key_sha256: Option<String> = None;
    let mut abis = BTreeSet::new();
    let mut has_aab_manifest = false;
    let mut has_apk_manifest = false;
    let mut aab_manifest: Option<ManifestInfo> = None;
    let mut apk_manifest: Option<ManifestInfo> = None;
    let mut has_embedded_mapping = false;
    let mut has_embedded_native_symbols = false;
    let mut unaligned_16kb_libs = BTreeSet::new();

    for idx in 0..archive.len() {
        let entry = archive
            .by_index(idx)
            .map_err(|err| InspectError::InvalidArchive {
                path: path_str.clone(),
                detail: err.to_string(),
            })?;
        let is_dir = entry.is_dir();
        let normalized = entry.name().replace('\\', "/");

        if is_signing_entry(&normalized) {
            signing_files.insert(normalized);
            if !is_dir && upload_key_sha256.is_none() {
                let mut buf = Vec::new();
                if entry
                    .take(MAX_SIGNING_CERT_BYTES)
                    .read_to_end(&mut buf)
                    .is_ok()
                {
                    upload_key_sha256 = extract_upload_key_sha256_from_pkcs7(&buf);
                }
            }
            continue;
        }

        if let Some(abi) = extract_abi_from_entry(&normalized) {
            abis.insert(abi.to_string());
        }

        if !is_dir && normalized == "base/manifest/AndroidManifest.xml" {
            has_aab_manifest = true;
            let mut buf = Vec::new();
            if entry.take(MAX_MANIFEST_BYTES).read_to_end(&mut buf).is_ok() {
                aab_manifest = parse_aab_manifest_proto(&buf);
            }
            continue;
        }

        if !is_dir && normalized == "AndroidManifest.xml" {
            has_apk_manifest = true;
            let mut buf = Vec::new();
            if entry.take(MAX_MANIFEST_BYTES).read_to_end(&mut buf).is_ok() {
                apk_manifest = parse_apk_manifest_axml(&buf);
            }
            continue;
        }

        if normalized == "BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map" {
            has_embedded_mapping = true;
            continue;
        }

        if normalized.starts_with("BUNDLE-METADATA/com.android.tools.build.debugsymbols/")
            && !normalized.ends_with('/')
        {
            has_embedded_native_symbols = true;
            continue;
        }

        if !is_dir
            && is_64bit_native_so_entry(&normalized)
            && reader_has_unaligned_16kb_pt_load(entry)
        {
            unaligned_16kb_libs.insert(normalized);
        }
    }

    let ext_is_apk = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("apk"));

    let kind = if has_aab_manifest {
        ArtifactKind::Aab
    } else if has_apk_manifest || ext_is_apk {
        ArtifactKind::Apk
    } else {
        ArtifactKind::Aab
    };

    let (has_manifest, manifest) = match kind {
        ArtifactKind::Aab => (has_aab_manifest, aab_manifest),
        ArtifactKind::Apk => (has_apk_manifest, apk_manifest),
    };

    let is_signed =
        !signing_files.is_empty() || (kind == ArtifactKind::Apk && has_v2_signing_block);

    Ok(ArtifactInspection {
        path: path_str,
        kind,
        size_bytes: metadata.len(),
        is_signed,
        has_v2_signing_block,
        signing_files: signing_files.into_iter().collect(),
        upload_key_sha256,
        abis: abis.into_iter().collect(),
        has_manifest,
        manifest,
        has_embedded_mapping,
        has_embedded_native_symbols,
        unaligned_16kb_libs: unaligned_16kb_libs.into_iter().collect(),
    })
}
