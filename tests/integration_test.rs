use std::fs::File;
use std::io::Write;
use std::path::Path;

use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

use playship_doctor::config::DoctorConfig;
use playship_doctor::i18n::Lang;
use playship_doctor::inspect::{inspect_artifact, ArtifactKind};
use playship_doctor::render::{render_check_report, OutputFormat};
use playship_doctor::rules::{evaluate_check, evaluate_diff, Severity};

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

fn build_elf64(p_align: u64) -> Vec<u8> {
    let mut buf = vec![0u8; 64 + 56];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2;
    buf[5] = 1;
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&1u16.to_le_bytes());
    buf[64..68].copy_from_slice(&1u32.to_le_bytes());
    buf[64 + 48..64 + 56].copy_from_slice(&p_align.to_le_bytes());
    buf
}

fn write_test_aab(
    path: &Path,
    pkg: &str,
    target_sdk: u64,
    permissions: &[&str],
    so_entries: &[(&str, u64)],
    signed: bool,
) {
    let file = File::create(path).expect("create temp aab");
    let mut zip = ZipWriter::new(file);
    let opts = SimpleFileOptions::default();

    let uses_sdk = make_node(
        "uses-sdk",
        &[
            make_attr_int("minSdkVersion", 24),
            make_attr_int("targetSdkVersion", target_sdk),
        ],
        &[],
    );
    let mut children = vec![uses_sdk];
    for p in permissions {
        children.push(make_node(
            "uses-permission",
            &[make_attr_str("name", p)],
            &[],
        ));
    }
    let manifest_bytes = make_node(
        "manifest",
        &[
            make_attr_str("package", pkg),
            make_attr_int("versionCode", 100),
            make_attr_str("versionName", "1.0.0"),
        ],
        &children,
    );

    zip.start_file("base/manifest/AndroidManifest.xml", opts)
        .unwrap();
    zip.write_all(&manifest_bytes).unwrap();

    if signed {
        zip.start_file("META-INF/UPLOAD.RSA", opts).unwrap();
        zip.write_all(b"dummy-sig-placeholder").unwrap();
    }

    for (entry_path, align) in so_entries {
        zip.start_file(*entry_path, opts).unwrap();
        zip.write_all(&build_elf64(*align)).unwrap();
    }

    zip.start_file(
        "BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map",
        opts,
    )
    .unwrap();
    zip.write_all(b"# mapping").unwrap();

    zip.start_file(
        "BUNDLE-METADATA/com.android.tools.build.debugsymbols/arm64-v8a/libok.so.sym",
        opts,
    )
    .unwrap();
    zip.write_all(b"sym").unwrap();

    zip.finish().unwrap();
}

#[test]
fn end_to_end_aab_check_and_diff() {
    let dir = tempdir().expect("tempdir");
    let prev_path = dir.path().join("prev.aab");
    let next_path = dir.path().join("next.aab");

    write_test_aab(
        &prev_path,
        "com.playship.test",
        35,
        &["android.permission.INTERNET"],
        &[("base/lib/arm64-v8a/libcore.so", 0x4000)],
        true,
    );

    write_test_aab(
        &next_path,
        "com.playship.test",
        35,
        &[
            "android.permission.INTERNET",
            "android.permission.SCHEDULE_EXACT_ALARM",
        ],
        &[
            ("base/lib/arm64-v8a/libcore.so", 0x4000),
            ("feature_ai/lib/x86_64/libunaligned.so", 0x1000),
        ],
        true,
    );

    let prev = inspect_artifact(&prev_path).expect("inspect prev");
    assert_eq!(prev.kind, ArtifactKind::Aab);
    assert!(prev.unaligned_16kb_libs.is_empty());

    let next = inspect_artifact(&next_path).expect("inspect next");
    assert_eq!(
        next.unaligned_16kb_libs,
        vec!["feature_ai/lib/x86_64/libunaligned.so".to_string()]
    );

    let cfg = DoctorConfig {
        expected_package_name: Some("com.playship.test".to_string()),
        ..DoctorConfig::default()
    };

    let check_report = evaluate_check(&next, &cfg, Lang::En);
    assert_eq!(check_report.summary.errors, 1);
    assert_eq!(check_report.summary.warnings, 1);

    let json = render_check_report(&check_report, OutputFormat::Json, Lang::En);
    assert!(json.contains("native.page_size_16kb"));
    assert!(json.contains("permissions.restricted"));

    let diff_report = evaluate_diff(&prev, &next, &cfg, Lang::Zh);
    assert_eq!(
        diff_report.metrics.permissions_added,
        vec!["android.permission.SCHEDULE_EXACT_ALARM".to_string()]
    );
    assert!(diff_report
        .findings
        .iter()
        .any(|f| f.id == "permissions.added" && f.severity == Severity::Warning));
}
