use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::config::DoctorConfig;
use crate::i18n::Lang;
use crate::inspect::pkcs7::normalize_sha256_fingerprint;
use crate::inspect::{ArtifactInspection, ArtifactKind};

pub const SCHEMA_VERSION: &str = "1";

/// High-risk / Google Play restricted permissions that require Policy Declaration review.
pub const SENSITIVE_PLAY_PERMISSIONS: &[&str] = &[
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.READ_CALL_LOG",
    "android.permission.READ_SMS",
    "android.permission.SEND_SMS",
    "android.permission.USE_EXACT_ALARM",
    "android.permission.SCHEDULE_EXACT_ALARM",
    "android.permission.FOREGROUND_SERVICE_LOCATION",
    "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION",
    "android.permission.PACKAGE_USAGE_STATS",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Pass,
    Info,
    Warning,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckFinding {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportSummary {
    pub errors: usize,
    pub warnings: usize,
    pub infos: usize,
    pub passed: usize,
}

impl ReportSummary {
    pub fn from_findings(findings: &[CheckFinding]) -> Self {
        let mut s = Self::default();
        for f in findings {
            match f.severity {
                Severity::Error => s.errors += 1,
                Severity::Warning => s.warnings += 1,
                Severity::Info => s.infos += 1,
                Severity::Pass => s.passed += 1,
            }
        }
        s
    }

    pub fn exit_code(&self, strict: bool) -> i32 {
        if self.errors > 0 {
            1
        } else if strict && self.warnings > 0 {
            2
        } else {
            0
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub schema_version: String,
    pub tool_version: String,
    pub artifact: ArtifactInspection,
    pub summary: ReportSummary,
    pub findings: Vec<CheckFinding>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffMetrics {
    pub size_before_bytes: u64,
    pub size_after_bytes: u64,
    pub size_delta_bytes: i64,
    pub size_delta_percent: f64,
    pub permissions_added: Vec<String>,
    pub permissions_removed: Vec<String>,
    pub upload_key_changed: bool,
    pub target_sdk_before: Option<u32>,
    pub target_sdk_after: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffReport {
    pub schema_version: String,
    pub tool_version: String,
    pub before: ArtifactInspection,
    pub after: ArtifactInspection,
    pub metrics: DiffMetrics,
    pub summary: ReportSummary,
    pub findings: Vec<CheckFinding>,
}

/// Returns any permissions from `permissions` that appear in [`SENSITIVE_PLAY_PERMISSIONS`].
pub fn flag_sensitive_permissions(permissions: &[String]) -> Vec<String> {
    let mut flagged = BTreeSet::new();
    for perm in permissions {
        let trimmed = perm.trim();
        if SENSITIVE_PLAY_PERMISSIONS.contains(&trimmed) {
            flagged.insert(trimmed.to_string());
        }
    }
    flagged.into_iter().collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrivacyUrlIssue {
    NotHttps,
    InvalidHost,
    PrivateOrLocalHost,
}

/// Offline-only validation for `privacy_policy_url` (must be `https://` with a public domain).
pub fn validate_privacy_policy_url_offline(raw: &str) -> Result<(), PrivacyUrlIssue> {
    let trimmed = raw.trim();
    let Some(rest) = trimmed.strip_prefix("https://") else {
        return Err(PrivacyUrlIssue::NotHttps);
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(PrivacyUrlIssue::InvalidHost);
    }

    let host_lower = if authority.starts_with('[') {
        let Some(end) = authority.find(']') else {
            return Err(PrivacyUrlIssue::InvalidHost);
        };
        authority[1..end].to_ascii_lowercase()
    } else {
        authority
            .split(':')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
    };

    if host_lower.is_empty() || host_lower.contains(char::is_whitespace) {
        return Err(PrivacyUrlIssue::InvalidHost);
    }

    if host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower.ends_with(".local")
        || host_lower.ends_with(".internal")
        || host_lower == "::1"
        || host_lower.starts_with("fc")
        || host_lower.starts_with("fd")
        || host_lower.starts_with("fe80:")
    {
        return Err(PrivacyUrlIssue::PrivateOrLocalHost);
    }

    let octets: Vec<u8> = host_lower
        .split('.')
        .filter_map(|p| p.parse::<u8>().ok())
        .collect();
    if octets.len() == 4 && host_lower.split('.').count() == 4 {
        let is_private = octets[0] == 10
            || octets[0] == 127
            || octets[0] == 0
            || (octets[0] == 192 && octets[1] == 168)
            || (octets[0] == 169 && octets[1] == 254)
            || (octets[0] == 172 && (16..=31).contains(&octets[1]));
        if is_private {
            return Err(PrivacyUrlIssue::PrivateOrLocalHost);
        }
    } else if !host_lower.contains('.') {
        return Err(PrivacyUrlIssue::InvalidHost);
    }

    Ok(())
}

pub fn format_bytes(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const KIB: f64 = 1024.0;
    let b = bytes as f64;
    if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_signed_bytes(delta: i64) -> String {
    let sign = if delta >= 0 { "+" } else { "-" };
    format!("{sign}{}", format_bytes(delta.unsigned_abs()))
}

fn build_remove_permission_snippet(perms: &[String]) -> String {
    let mut lines = Vec::with_capacity(perms.len());
    for p in perms {
        lines.push(format!(
            "<uses-permission android:name=\"{p}\" tools:node=\"remove\" />"
        ));
    }
    lines.join("\n")
}

/// Evaluates all v0.1.0 Google Play pre-release rules on a single `.aab` or `.apk`.
pub fn evaluate_check(
    inspection: &ArtifactInspection,
    config: &DoctorConfig,
    lang: Lang,
) -> CheckReport {
    let mut findings = Vec::new();

    // 1. archive.valid
    if inspection.has_manifest && inspection.manifest.is_some() {
        findings.push(CheckFinding {
            id: "archive.valid".to_string(),
            severity: Severity::Pass,
            title: lang
                .pick("Archive & Manifest integrity", "归档与 Manifest 完整性")
                .to_string(),
            message: match lang {
                Lang::En => format!(
                    "Valid {} archive ({}) with readable AndroidManifest.xml.",
                    inspection.kind,
                    format_bytes(inspection.size_bytes)
                ),
                Lang::Zh => format!(
                    "有效的 {} 归档（{}），AndroidManifest.xml 解析正常。",
                    inspection.kind,
                    format_bytes(inspection.size_bytes)
                ),
            },
            hint: None,
            details: Vec::new(),
        });
    } else {
        findings.push(CheckFinding {
            id: "archive.valid".to_string(),
            severity: Severity::Error,
            title: lang
                .pick("Archive & Manifest integrity", "归档与 Manifest 完整性")
                .to_string(),
            message: lang
                .pick(
                    "AndroidManifest.xml is missing or could not be decoded.",
                    "缺少 AndroidManifest.xml 或二进制 Manifest 无法解码。",
                )
                .to_string(),
            hint: Some(
                lang.pick(
                    "Ensure you built a standard Android .aab or .apk via Gradle.",
                    "请确认该产物是通过 Gradle 正常构建的 Android .aab 或 .apk。",
                )
                .to_string(),
            ),
            details: Vec::new(),
        });
    }

    // 2. signing.present
    if inspection.is_signed {
        let sig_desc = if !inspection.signing_files.is_empty() {
            inspection.signing_files.join(", ")
        } else {
            "APK Signature Scheme v2/v3".to_string()
        };
        findings.push(CheckFinding {
            id: "signing.present".to_string(),
            severity: Severity::Pass,
            title: lang.pick("Release signature", "正式签名校验").to_string(),
            message: match lang {
                Lang::En => format!("Artifact is signed ({sig_desc})."),
                Lang::Zh => format!("产物已签名（{sig_desc}）。"),
            },
            hint: None,
            details: Vec::new(),
        });
    } else {
        findings.push(CheckFinding {
            id: "signing.present".to_string(),
            severity: Severity::Error,
            title: lang.pick("Release signature", "正式签名校验").to_string(),
            message: lang
                .pick(
                    "Artifact is unsigned and will be rejected by Google Play.",
                    "产物未签名，Google Play 将直接拒绝上传。",
                )
                .to_string(),
            hint: Some(
                lang.pick(
                    "Configure signingConfigs.release in build.gradle and sign with your upload key.",
                    "请在 build.gradle 中配置 signingConfigs.release 并使用 Upload Key 签名。",
                )
                .to_string(),
            ),
            details: Vec::new(),
        });
    }

    // 3. signing.upload_key
    if let Some(expected_raw) = config
        .expected_upload_key_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match (
            normalize_sha256_fingerprint(expected_raw),
            inspection
                .upload_key_sha256
                .as_deref()
                .and_then(normalize_sha256_fingerprint),
        ) {
            (None, _) => {
                findings.push(CheckFinding {
                    id: "signing.upload_key".to_string(),
                    severity: Severity::Error,
                    title: lang
                        .pick("Upload Key SHA-256", "Upload Key SHA-256 核验")
                        .to_string(),
                    message: match lang {
                        Lang::En => format!(
                            "Configured expected_upload_key_sha256 is not a valid SHA-256 fingerprint: {expected_raw}"
                        ),
                        Lang::Zh => format!(
                            "配置的 expected_upload_key_sha256 不是合法的 SHA-256 指纹：{expected_raw}"
                        ),
                    },
                    hint: None,
                    details: Vec::new(),
                });
            }
            (Some(exp), Some(act)) if exp == act => {
                findings.push(CheckFinding {
                    id: "signing.upload_key".to_string(),
                    severity: Severity::Pass,
                    title: lang
                        .pick("Upload Key SHA-256", "Upload Key SHA-256 核验")
                        .to_string(),
                    message: match lang {
                        Lang::En => format!("Upload Key matches pinned SHA-256 ({act})."),
                        Lang::Zh => format!("Upload Key 与配置指纹一致（{act}）。"),
                    },
                    hint: None,
                    details: Vec::new(),
                });
            }
            (Some(exp), Some(act)) => {
                findings.push(CheckFinding {
                    id: "signing.upload_key".to_string(),
                    severity: Severity::Error,
                    title: lang
                        .pick("Upload Key SHA-256", "Upload Key SHA-256 核验")
                        .to_string(),
                    message: lang
                        .pick(
                            "Upload Key SHA-256 does NOT match expected_upload_key_sha256.",
                            "Upload Key SHA-256 与配置的 expected_upload_key_sha256 不一致。",
                        )
                        .to_string(),
                    hint: Some(
                        lang.pick(
                            "Verify you did not accidentally sign with a debug or wrong-account keystore.",
                            "请核对是否误用了 debug 密钥库或其他账号的签名证书。",
                        )
                        .to_string(),
                    ),
                    details: vec![format!("expected: {exp}"), format!("actual:   {act}")],
                });
            }
            (Some(_), None) => {
                findings.push(CheckFinding {
                    id: "signing.upload_key".to_string(),
                    severity: Severity::Warning,
                    title: lang
                        .pick("Upload Key SHA-256", "Upload Key SHA-256 核验")
                        .to_string(),
                    message: lang
                        .pick(
                            "Could not extract PKCS#7 certificate (e.g., v2-only APK without META-INF/*.RSA).",
                            "未能提取 PKCS#7 证书指纹（例如仅含 v2 签名且无 META-INF/*.RSA 的 APK）。",
                        )
                        .to_string(),
                    hint: None,
                    details: Vec::new(),
                });
            }
        }
    }

    if let Some(manifest) = inspection.manifest.as_ref() {
        // 4. manifest.debuggable
        if manifest.debuggable {
            findings.push(CheckFinding {
                id: "manifest.debuggable".to_string(),
                severity: Severity::Error,
                title: lang.pick("Debuggable flag", "可调试标志检查").to_string(),
                message: lang
                    .pick(
                        "android:debuggable=\"true\" is enabled; Google Play rejects debuggable releases.",
                        "检测到 android:debuggable=\"true\"，Google Play 严禁上传可调试包。",
                    )
                    .to_string(),
                hint: Some(
                    lang.pick(
                        "Remove android:debuggable from AndroidManifest.xml and build the release variant.",
                        "请移除 AndroidManifest.xml 中的 android:debuggable 并使用 release 变体打包。",
                    )
                    .to_string(),
                ),
                details: Vec::new(),
            });
        } else {
            findings.push(CheckFinding {
                id: "manifest.debuggable".to_string(),
                severity: Severity::Pass,
                title: lang.pick("Debuggable flag", "可调试标志检查").to_string(),
                message: lang
                    .pick(
                        "android:debuggable is false (release-safe).",
                        "android:debuggable 为 false（符合正式发布要求）。",
                    )
                    .to_string(),
                hint: None,
                details: Vec::new(),
            });
        }

        // 5. manifest.package_name
        if let Some(expected_pkg) = config
            .expected_package_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match manifest.package_name.as_deref() {
                Some(actual) if actual == expected_pkg => {
                    findings.push(CheckFinding {
                        id: "manifest.package_name".to_string(),
                        severity: Severity::Pass,
                        title: lang
                            .pick("Package name guard", "包名一致性守卫")
                            .to_string(),
                        message: match lang {
                            Lang::En => format!("Package name matches ({actual})."),
                            Lang::Zh => format!("包名与配置一致（{actual}）。"),
                        },
                        hint: None,
                        details: Vec::new(),
                    });
                }
                actual => {
                    let actual_str = actual.unwrap_or("<missing>");
                    findings.push(CheckFinding {
                        id: "manifest.package_name".to_string(),
                        severity: Severity::Error,
                        title: lang.pick("Package name guard", "包名一致性守卫").to_string(),
                        message: match lang {
                            Lang::En => format!(
                                "Package name mismatch: expected '{expected_pkg}', got '{actual_str}'."
                            ),
                            Lang::Zh => format!(
                                "包名不一致：期望 '{expected_pkg}'，实际为 '{actual_str}'。"
                            ),
                        },
                        hint: Some(
                            lang.pick(
                                "Check your Gradle productFlavor or applicationIdSuffix before uploading.",
                                "请检查 Gradle 的 productFlavor 或 applicationIdSuffix 是否打错变体。",
                            )
                            .to_string(),
                        ),
                        details: Vec::new(),
                    });
                }
            }
        }

        // 6. policy.target_sdk
        let min_sdk_req = config.min_target_sdk;
        match manifest.target_sdk {
            Some(tsdk) if tsdk >= min_sdk_req => {
                findings.push(CheckFinding {
                    id: "policy.target_sdk".to_string(),
                    severity: Severity::Pass,
                    title: lang
                        .pick("Target SDK policy", "Target API 政策达标")
                        .to_string(),
                    message: match lang {
                        Lang::En => {
                            format!(
                                "targetSdkVersion = {tsdk} (meets requirement >= {min_sdk_req})."
                            )
                        }
                        Lang::Zh => {
                            format!("targetSdkVersion = {tsdk}（满足要求 >= {min_sdk_req}）。")
                        }
                    },
                    hint: None,
                    details: Vec::new(),
                });
            }
            Some(tsdk) => {
                findings.push(CheckFinding {
                    id: "policy.target_sdk".to_string(),
                    severity: Severity::Error,
                    title: lang.pick("Target SDK policy", "Target API 政策达标").to_string(),
                    message: match lang {
                        Lang::En => format!(
                            "targetSdkVersion = {tsdk} is below Google Play requirement (>= {min_sdk_req})."
                        ),
                        Lang::Zh => format!(
                            "targetSdkVersion = {tsdk} 低于 Google Play 强制要求（>= {min_sdk_req}）。"
                        ),
                    },
                    hint: Some(match lang {
                        Lang::En => format!(
                            "Update targetSdk to {min_sdk_req} in your module build.gradle(.kts)."
                        ),
                        Lang::Zh => format!(
                            "请在模块 build.gradle(.kts) 中将 targetSdk 升级至 {min_sdk_req}。"
                        ),
                    }),
                    details: Vec::new(),
                });
            }
            None => {
                findings.push(CheckFinding {
                    id: "policy.target_sdk".to_string(),
                    severity: Severity::Warning,
                    title: lang
                        .pick("Target SDK policy", "Target API 政策达标")
                        .to_string(),
                    message: lang
                        .pick(
                            "targetSdkVersion was not found in AndroidManifest.xml.",
                            "未能从 AndroidManifest.xml 中读取到 targetSdkVersion。",
                        )
                        .to_string(),
                    hint: None,
                    details: Vec::new(),
                });
            }
        }

        // 8. permissions.restricted
        let ack_set: BTreeSet<&str> = config
            .acknowledged_permissions
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let sensitive = flag_sensitive_permissions(&manifest.permissions);
        let unacknowledged: Vec<String> = sensitive
            .iter()
            .filter(|p| !ack_set.contains(p.as_str()))
            .cloned()
            .collect();

        if unacknowledged.is_empty() {
            let msg = if sensitive.is_empty() {
                lang.pick(
                    "No Google Play restricted permissions detected.",
                    "未检测到 Google Play 高危受限权限。",
                )
                .to_string()
            } else {
                match lang {
                    Lang::En => format!(
                        "{} restricted permission(s) detected, all acknowledged in config.",
                        sensitive.len()
                    ),
                    Lang::Zh => format!(
                        "检测到 {} 项受限权限，均已在配置白名单中确认。",
                        sensitive.len()
                    ),
                }
            };
            findings.push(CheckFinding {
                id: "permissions.restricted".to_string(),
                severity: Severity::Pass,
                title: lang
                    .pick("Restricted permissions", "Google Play 受限权限")
                    .to_string(),
                message: msg,
                hint: None,
                details: Vec::new(),
            });
        } else {
            let snippet = build_remove_permission_snippet(&unacknowledged);
            findings.push(CheckFinding {
                id: "permissions.restricted".to_string(),
                severity: Severity::Warning,
                title: lang
                    .pick("Restricted permissions", "Google Play 受限权限")
                    .to_string(),
                message: match lang {
                    Lang::En => format!(
                        "Found {} unacknowledged restricted permission(s) requiring Play Console Policy Declaration.",
                        unacknowledged.len()
                    ),
                    Lang::Zh => format!(
                        "发现 {} 项未豁免的 Google Play 受限权限，上架前需完成政策声明或移除。",
                        unacknowledged.len()
                    ),
                },
                hint: Some(match lang {
                    Lang::En => format!(
                        "If unused (pulled in by an SDK), remove in AndroidManifest.xml:\n{snippet}\nOr add declared permissions to acknowledged_permissions in .playship-doctor.toml."
                    ),
                    Lang::Zh => format!(
                        "若为第三方 SDK 误带入，可在 AndroidManifest.xml 中剔除：\n{snippet}\n若已在 Play Console 完成声明，请将其加入 .playship-doctor.toml 的 acknowledged_permissions。"
                    ),
                }),
                details: unacknowledged,
            });
        }
    }

    // 7. native.page_size_16kb
    if inspection.unaligned_16kb_libs.is_empty() {
        let msg = if inspection.abis.is_empty() {
            lang.pick(
                "No native .so libraries present (16 KB page-size compliant).",
                "不含 Native .so 库（天然满足 16 KB 页对齐要求）。",
            )
            .to_string()
        } else {
            match lang {
                Lang::En => format!(
                    "All 64-bit ELF libraries are 16 KB aligned (ABIs: {}).",
                    inspection.abis.join(", ")
                ),
                Lang::Zh => format!(
                    "全部 64 位 ELF 原生库均已满足 16 KB 内存页对齐（ABI：{}）。",
                    inspection.abis.join(", ")
                ),
            }
        };
        findings.push(CheckFinding {
            id: "native.page_size_16kb".to_string(),
            severity: Severity::Pass,
            title: lang
                .pick("16 KB memory page alignment", "16 KB 内存页对齐")
                .to_string(),
            message: msg,
            hint: None,
            details: Vec::new(),
        });
    } else {
        findings.push(CheckFinding {
            id: "native.page_size_16kb".to_string(),
            severity: Severity::Error,
            title: lang
                .pick("16 KB memory page alignment", "16 KB 内存页对齐")
                .to_string(),
            message: match lang {
                Lang::En => format!(
                    "{} 64-bit native library(s) have PT_LOAD p_align < 16 KB (0x4000).",
                    inspection.unaligned_16kb_libs.len()
                ),
                Lang::Zh => format!(
                    "发现 {} 个 64 位原生库的 PT_LOAD 段未达到 16 KB（0x4000）对齐，将触发 Google Play 拒审。",
                    inspection.unaligned_16kb_libs.len()
                ),
            },
            hint: Some(
                lang.pick(
                    "Upgrade to AGP >= 8.5.1 and NDK >= r28 (or pass -Wl,-z,max-page-size=16384) and update prebuilt third-party SDKs.",
                    "请升级至 AGP >= 8.5.1 与 NDK >= r28（或添加链接参数 -Wl,-z,max-page-size=16384），并更新未对齐的第三方预编译 SDK。",
                )
                .to_string(),
            ),
            details: inspection.unaligned_16kb_libs.clone(),
        });
    }

    // 9 & 10. AAB-specific embedded symbols & mapping checks
    if inspection.kind == ArtifactKind::Aab {
        if !inspection.abis.is_empty() && !inspection.has_embedded_native_symbols {
            findings.push(CheckFinding {
                id: "artifacts.symbols".to_string(),
                severity: Severity::Warning,
                title: lang
                    .pick("Native debug symbols", "Native 调试符号")
                    .to_string(),
                message: lang
                    .pick(
                        "Native .so libraries found, but no embedded debug symbols inside BUNDLE-METADATA.",
                        "包含 Native .so 库，但 AAB 未内嵌调试符号（BUNDLE-METADATA/.../debugsymbols）。",
                    )
                    .to_string(),
                hint: Some(
                    lang.pick(
                        "Set `ndk.debugSymbolLevel = \"SYMBOL_TABLE\"` (or \"FULL\") in release buildType for readable Play Console crash traces.",
                        "建议在 release buildType 中配置 `ndk.debugSymbolLevel = \"SYMBOL_TABLE\"`（或 \"FULL\"），便于 Play Console 还原崩溃堆栈。",
                    )
                    .to_string(),
                ),
                details: Vec::new(),
            });
        }

        if !inspection.has_embedded_mapping {
            findings.push(CheckFinding {
                id: "artifacts.mapping".to_string(),
                severity: Severity::Info,
                title: lang
                    .pick("R8 / ProGuard mapping", "R8 / ProGuard 混淆映射表")
                    .to_string(),
                message: lang
                    .pick(
                        "No embedded proguard.map found inside AAB.",
                        "AAB 中未检测到内嵌的 proguard.map 混淆映射文件。",
                    )
                    .to_string(),
                hint: Some(
                    lang.pick(
                        "Enable `isMinifyEnabled = true` in release builds or upload mapping.txt separately if you obfuscate.",
                        "若开启了代码混淆，请确认 `isMinifyEnabled = true` 正常生成并内嵌了 mapping 文件。",
                    )
                    .to_string(),
                ),
                details: Vec::new(),
            });
        }
    }

    // 11. policy.privacy_url (offline validation only)
    if let Some(url) = config
        .privacy_policy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match validate_privacy_policy_url_offline(url) {
            Ok(()) => {
                findings.push(CheckFinding {
                    id: "policy.privacy_url".to_string(),
                    severity: Severity::Pass,
                    title: lang
                        .pick("Privacy policy URL (offline)", "隐私政策链接校验（离线）")
                        .to_string(),
                    message: match lang {
                        Lang::En => format!("Valid public HTTPS URL: {url}"),
                        Lang::Zh => format!("合法的公开 HTTPS 链接：{url}"),
                    },
                    hint: None,
                    details: Vec::new(),
                });
            }
            Err(issue) => {
                let reason = match issue {
                    PrivacyUrlIssue::NotHttps => lang.pick(
                        "URL must use https:// (http:// is rejected by Google Play).",
                        "链接必须使用 https:// 协议（Google Play 不接受 http://）。",
                    ),
                    PrivacyUrlIssue::InvalidHost => lang.pick(
                        "URL does not contain a valid public domain host.",
                        "链接缺少合法的公网域名主机名。",
                    ),
                    PrivacyUrlIssue::PrivateOrLocalHost => lang.pick(
                        "URL points to localhost or a private/internal network address.",
                        "链接指向 localhost 或内网/私有地址，公网无法访问。",
                    ),
                };
                findings.push(CheckFinding {
                    id: "policy.privacy_url".to_string(),
                    severity: Severity::Warning,
                    title: lang
                        .pick("Privacy policy URL (offline)", "隐私政策链接校验（离线）")
                        .to_string(),
                    message: format!("{reason} ({url})"),
                    hint: Some(
                        lang.pick(
                            "Provide a publicly accessible HTTPS privacy policy URL.",
                            "请填写公网可直接访问的 HTTPS 隐私政策网址。",
                        )
                        .to_string(),
                    ),
                    details: Vec::new(),
                });
            }
        }
    }

    let summary = ReportSummary::from_findings(&findings);
    CheckReport {
        schema_version: SCHEMA_VERSION.to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        artifact: inspection.clone(),
        summary,
        findings,
    }
}

/// Evaluates diff rules comparing `before` (previous release) and `after` (new candidate).
pub fn evaluate_diff(
    before: &ArtifactInspection,
    after: &ArtifactInspection,
    config: &DoctorConfig,
    lang: Lang,
) -> DiffReport {
    let after_check = evaluate_check(after, config, lang);
    let mut findings = after_check.findings;

    // 1. Upload Key change guard
    let prev_fp = before
        .upload_key_sha256
        .as_deref()
        .and_then(normalize_sha256_fingerprint);
    let next_fp = after
        .upload_key_sha256
        .as_deref()
        .and_then(normalize_sha256_fingerprint);
    let upload_key_changed = match (&prev_fp, &next_fp) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    };

    if upload_key_changed {
        findings.push(CheckFinding {
            id: "signing.upload_key_changed".to_string(),
            severity: Severity::Error,
            title: lang
                .pick("Upload Key diff", "Upload Key 变更核验")
                .to_string(),
            message: lang
                .pick(
                    "Upload Key SHA-256 changed compared to the previous release!",
                    "Upload Key SHA-256 相比上一版本发生了变更！",
                )
                .to_string(),
            hint: Some(
                lang.pick(
                    "Google Play rejects updates signed with a different upload key unless a key reset was approved.",
                    "除非已在 Play Console 申请重置上传密钥，否则更换签名证书会导致上传失败。",
                )
                .to_string(),
            ),
            details: vec![
                format!("before: {}", prev_fp.as_deref().unwrap_or("-")),
                format!("after:  {}", next_fp.as_deref().unwrap_or("-")),
            ],
        });
    }

    // 2. Permission diff
    let prev_perms: BTreeSet<&str> = before
        .manifest
        .as_ref()
        .map(|m| m.permissions.iter().map(String::as_str).collect())
        .unwrap_or_default();
    let next_perms: BTreeSet<&str> = after
        .manifest
        .as_ref()
        .map(|m| m.permissions.iter().map(String::as_str).collect())
        .unwrap_or_default();

    let permissions_added: Vec<String> = next_perms
        .difference(&prev_perms)
        .map(|s| (*s).to_string())
        .collect();
    let permissions_removed: Vec<String> = prev_perms
        .difference(&next_perms)
        .map(|s| (*s).to_string())
        .collect();

    if !permissions_added.is_empty() {
        let snippet = build_remove_permission_snippet(&permissions_added);
        findings.push(CheckFinding {
            id: "permissions.added".to_string(),
            severity: Severity::Warning,
            title: lang
                .pick("New permissions added", "较旧版新增权限")
                .to_string(),
            message: match lang {
                Lang::En => format!(
                    "{} new permission(s) introduced compared to the previous artifact.",
                    permissions_added.len()
                ),
                Lang::Zh => format!(
                    "相比旧版本新增了 {} 项权限（请确认是否由第三方 SDK 静默引入）。",
                    permissions_added.len()
                ),
            },
            hint: Some(match lang {
                Lang::En => format!("If unexpected, strip them in AndroidManifest.xml:\n{snippet}"),
                Lang::Zh => format!("若非预期引入，可在 AndroidManifest.xml 中剔除：\n{snippet}"),
            }),
            details: permissions_added.clone(),
        });
    } else {
        findings.push(CheckFinding {
            id: "permissions.added".to_string(),
            severity: Severity::Pass,
            title: lang
                .pick("New permissions added", "较旧版新增权限")
                .to_string(),
            message: lang
                .pick(
                    "No new permissions added compared to the previous artifact.",
                    "相比旧版本未新增任何权限。",
                )
                .to_string(),
            hint: None,
            details: Vec::new(),
        });
    }

    // 3. Size bloat check
    let delta_i128 = i128::from(after.size_bytes) - i128::from(before.size_bytes);
    let size_delta_bytes =
        i64::try_from(delta_i128).unwrap_or(if delta_i128 >= 0 { i64::MAX } else { i64::MIN });
    let size_delta_percent = if before.size_bytes > 0 {
        (delta_i128 as f64 / before.size_bytes as f64) * 100.0
    } else {
        0.0
    };

    let delta_mb = size_delta_bytes as f64 / (1024.0 * 1024.0);
    let is_bloated = (size_delta_percent >= config.size.max_delta_percent
        && delta_mb >= config.size.min_delta_mb_for_percent)
        || delta_mb >= config.size.max_delta_mb;

    if is_bloated {
        findings.push(CheckFinding {
            id: "size.bloat".to_string(),
            severity: Severity::Warning,
            title: lang.pick("Bundle size bloat", "包体积异常膨胀").to_string(),
            message: match lang {
                Lang::En => format!(
                    "Artifact grew by {} ({:+.1}%): {} -> {}.",
                    format_signed_bytes(size_delta_bytes),
                    size_delta_percent,
                    format_bytes(before.size_bytes),
                    format_bytes(after.size_bytes)
                ),
                Lang::Zh => format!(
                    "包体积增长 {}（{:+.1}%）：{} -> {}。",
                    format_signed_bytes(size_delta_bytes),
                    size_delta_percent,
                    format_bytes(before.size_bytes),
                    format_bytes(after.size_bytes)
                ),
            },
            hint: Some(
                lang.pick(
                    "Inspect newly added assets, native .so files, or unminified dependencies.",
                    "请检查是否误打入了未压缩大资源、多余 ABI 的 .so 或未混淆依赖。",
                )
                .to_string(),
            ),
            details: Vec::new(),
        });
    } else {
        findings.push(CheckFinding {
            id: "size.bloat".to_string(),
            severity: Severity::Pass,
            title: lang.pick("Bundle size delta", "包体积变化").to_string(),
            message: match lang {
                Lang::En => format!(
                    "Size change is within threshold: {} ({:+.1}%), {} -> {}.",
                    format_signed_bytes(size_delta_bytes),
                    size_delta_percent,
                    format_bytes(before.size_bytes),
                    format_bytes(after.size_bytes)
                ),
                Lang::Zh => format!(
                    "包体积变化在阈值内：{}（{:+.1}%），{} -> {}。",
                    format_signed_bytes(size_delta_bytes),
                    size_delta_percent,
                    format_bytes(before.size_bytes),
                    format_bytes(after.size_bytes)
                ),
            },
            hint: None,
            details: Vec::new(),
        });
    }

    let metrics = DiffMetrics {
        size_before_bytes: before.size_bytes,
        size_after_bytes: after.size_bytes,
        size_delta_bytes,
        size_delta_percent: (size_delta_percent * 10.0).round() / 10.0,
        permissions_added,
        permissions_removed,
        upload_key_changed,
        target_sdk_before: before.manifest.as_ref().and_then(|m| m.target_sdk),
        target_sdk_after: after.manifest.as_ref().and_then(|m| m.target_sdk),
    };

    let summary = ReportSummary::from_findings(&findings);
    DiffReport {
        schema_version: SCHEMA_VERSION.to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        before: before.clone(),
        after: after.clone(),
        metrics,
        summary,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect::ManifestInfo;

    fn sample_inspection() -> ArtifactInspection {
        ArtifactInspection {
            path: "app-release.aab".to_string(),
            kind: ArtifactKind::Aab,
            size_bytes: 10 * 1024 * 1024,
            is_signed: true,
            has_v2_signing_block: false,
            signing_files: vec!["META-INF/UPLOAD.RSA".to_string()],
            upload_key_sha256: Some(
                "AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99"
                    .to_string(),
            ),
            abis: vec!["arm64-v8a".to_string()],
            has_manifest: true,
            manifest: Some(ManifestInfo {
                package_name: Some("com.example.app".to_string()),
                version_code: Some(10),
                version_name: Some("1.0.0".to_string()),
                min_sdk: Some(24),
                target_sdk: Some(35),
                debuggable: false,
                permissions: vec!["android.permission.INTERNET".to_string()],
            }),
            has_embedded_mapping: true,
            has_embedded_native_symbols: true,
            unaligned_16kb_libs: Vec::new(),
        }
    }

    #[test]
    fn clean_release_passes_all_checks() {
        let insp = sample_inspection();
        let cfg = DoctorConfig {
            expected_package_name: Some("com.example.app".to_string()),
            privacy_policy_url: Some("https://example.com/privacy".to_string()),
            ..DoctorConfig::default()
        };
        let report = evaluate_check(&insp, &cfg, Lang::En);
        assert_eq!(report.summary.errors, 0);
        assert_eq!(report.summary.warnings, 0);
        assert_eq!(report.summary.exit_code(false), 0);
        assert_eq!(report.summary.exit_code(true), 0);
    }

    #[test]
    fn flags_debuggable_low_sdk_and_16kb_as_errors() {
        let mut insp = sample_inspection();
        insp.manifest.as_mut().unwrap().debuggable = true;
        insp.manifest.as_mut().unwrap().target_sdk = Some(34);
        insp.unaligned_16kb_libs
            .push("base/lib/arm64-v8a/libfoo.so".to_string());

        let report = evaluate_check(&insp, &DoctorConfig::default(), Lang::Zh);
        assert_eq!(report.summary.errors, 3);
        assert_eq!(report.summary.exit_code(false), 1);
    }

    #[test]
    fn offline_privacy_url_validation_rejects_http_and_private_hosts() {
        assert_eq!(
            validate_privacy_policy_url_offline("https://example.com/privacy"),
            Ok(())
        );
        assert_eq!(
            validate_privacy_policy_url_offline("http://example.com/privacy"),
            Err(PrivacyUrlIssue::NotHttps)
        );
        assert_eq!(
            validate_privacy_policy_url_offline("https://dev.local/privacy"),
            Err(PrivacyUrlIssue::PrivateOrLocalHost)
        );
        assert_eq!(
            validate_privacy_policy_url_offline("https://service.internal/privacy"),
            Err(PrivacyUrlIssue::PrivateOrLocalHost)
        );
    }
}
