# Check Rules & Remediation Guide

[English](./checks.md) | [简体中文](./checks.zh-CN.md)

Every rule in `playship-doctor` runs 100% offline directly on your `.aab` or `.apk` artifact.

## `archive.valid` (Error)
Verifies the file is a valid ZIP archive containing a decodable `AndroidManifest.xml` (`base/manifest/AndroidManifest.xml` in Protobuf format for `.aab`, or root `AndroidManifest.xml` in Binary AXML format for `.apk`).

## `signing.present` (Error)
Checks for release signatures (`META-INF/*.RSA`, `.DSA`, `.EC` for AAB/APK v1, plus APK Signature Scheme v2/v3 `"APK Sig Block 42"` detection for APKs).

**Fix**: Ensure `signingConfigs.release` is configured and attached to `buildTypes.release` in your module `build.gradle(.kts)`.

## `signing.upload_key` (Error)
Extracts the signing certificate from `META-INF/*.RSA/.DSA/.EC` via a pure-Rust DER/PKCS#7 parser, computes its SHA-256 fingerprint, and compares it against `expected_upload_key_sha256` in `.playship-doctor.toml`.

**Fix**: Run `playship-doctor init --from your-known-good.aab` to pin the expected fingerprint, or check your keystore alias/file if a mismatch is reported.

## `manifest.debuggable` (Error)
Fails if `android:debuggable="true"` is set on `<application>`. Google Play permanently rejects debuggable bundles.

**Fix**: Remove any hardcoded `android:debuggable="true"` from `AndroidManifest.xml` and ensure you are running `:app:bundleRelease` rather than `:app:bundleDebug`.

## `manifest.package_name` (Error)
If `expected_package_name` is configured, verifies the manifest's `package` attribute matches exactly. Prevents uploading staging/dev flavors to production.

## `policy.target_sdk` (Error)
Verifies `targetSdkVersion >= min_target_sdk` (defaults to `35` per Google Play's Android 15 target API requirement).

**Fix**: Update `targetSdk = 35` in `android.defaultConfig` inside your module `build.gradle(.kts)`.

## `native.page_size_16kb` (Error)
Streams the ELF64 header and program header table of every 64-bit `.so` library (`arm64-v8a` and `x86_64`) across `base` and all dynamic feature modules (AAB) or `lib/<abi>/*.so` (APK). Fails if any `PT_LOAD` segment has `p_align < 0x4000` (16 KB).

**Fix**:
1. Upgrade Android Gradle Plugin (AGP) to `>= 8.5.1` and NDK to `>= r28`.
2. If using NDK r27 or older, add `-Wl,-z,max-page-size=16384` to your native linker flags.
3. Update any third-party SDKs listed in the failing `.so` paths to 16 KB-compatible versions.

## `permissions.restricted` (Warning)
Flags 16 Google Play high-risk restricted permissions that require Policy Declarations (such as `QUERY_ALL_PACKAGES`, `MANAGE_EXTERNAL_STORAGE`, `READ_MEDIA_*`, `SCHEDULE_EXACT_ALARM`, `PACKAGE_USAGE_STATS`, `SYSTEM_ALERT_WINDOW`, etc.).

**Fix**:
- If a third-party library pulled in an unused permission, strip it in `AndroidManifest.xml`:
  ```xml
  <uses-permission android:name="android.permission.READ_MEDIA_IMAGES" tools:node="remove" />
  ```
- If your app genuinely requires it and you have declared it in Play Console, add it to `acknowledged_permissions` in `.playship-doctor.toml`.

## `permissions.added` (Warning, `diff` only)
Lists every permission present in the new artifact that was not in the previous release. Helps catch silent permission creep after bumping SDK versions.

## `size.bloat` (Warning, `diff` only)
Triggers when the new artifact grows by `>= +15%` (with at least `2 MiB` increase) or `>= +10 MiB` absolute growth. Both thresholds are customizable under `[size]` in `.playship-doctor.toml`.

## `artifacts.symbols` (Warning, AAB only) & `artifacts.mapping` (Info, AAB only)
Checks for `BUNDLE-METADATA/com.android.tools.build.debugsymbols/` (when native `.so` files exist) and `BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map`.

**Fix**:
```kotlin
buildTypes {
    release {
        isMinifyEnabled = true
        ndk {
            debugSymbolLevel = "SYMBOL_TABLE" // or "FULL"
        }
    }
}
```

## `policy.privacy_url` (Warning, Offline)
If `privacy_policy_url` is set in `.playship-doctor.toml`, verifies offline that it uses `https://` and targets a public domain (rejecting `http://`, `localhost`, `.local`, `.internal`, and private IP ranges).
