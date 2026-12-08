---
name: playship-doctor
description: Run offline Google Play pre-release compliance checks on Android .aab and .apk artifacts using playship-doctor. Trigger after building a release .aab/.apk, before publishing to Google Play, when debugging 16 KB ELF64 page-alignment rejections, or when auditing newly introduced SDK permissions between releases.
---

# PlayShip Doctor — Offline Google Play Preflight

Use `playship-doctor` to verify Android release artifacts (`.aab` or `.apk`) 100% offline in under 1 second before considering a build ready for Google Play.

## Prerequisites

Check whether `playship-doctor` is installed:

```bash
command -v playship-doctor
```

If missing, install via Homebrew or Cargo:

```bash
brew install playship-app/tap/playship-doctor
# or: cargo install playship-doctor
```

## Standard Workflow

### 1. Single Artifact Preflight (`check`)

Always request `--format json` when parsing results programmatically:

```bash
playship-doctor check <path-to-artifact.aab-or-.apk> --format json
```

### 2. Regression Check Against Previous Release (`diff`)

When a previous release artifact is available, compare them to catch silent SDK permission creep, Upload Key changes, or abnormal bundle bloat:

```bash
playship-doctor diff <prev-release.aab> <new-release.aab> --format json
```

### 3. Pin Project Baseline (`init`)

If `.playship-doctor.toml` does not exist yet and the user has a known-good release artifact:

```bash
playship-doctor init --from <known-good-release.aab>
```

## Interpreting Exit Codes & JSON Findings

| Exit Code | Meaning | Agent Action |
| :---: | :--- | :--- |
| `0` | Passed (no `error` findings) | Safe to report build as Play-ready; surface any `warning` items concisely. |
| `1` | One or more `error` findings (hard Play rejection) | **Do not** mark release ready. Fix every `error` finding and re-run `playship-doctor`. |
| `2` | Warnings found under `--strict` | Review warnings with the user (declare in Play Console or strip unused permissions). |
| `3` | Invalid path, corrupt ZIP/archive, or invalid TOML | Verify the build output path and `.playship-doctor.toml` syntax. |

## Remediation Playbook

- **`native.page_size_16kb` (`error`)**: Lists exact unaligned 64-bit `.so` paths (`arm64-v8a` / `x86_64`). Upgrade AGP `>= 8.5.1` and NDK `>= r28` (or pass `-Wl,-z,max-page-size=16384`), or update the prebuilt third-party SDK containing that `.so`.
- **`manifest.debuggable` (`error`)**: Remove hardcoded `android:debuggable="true"` and build the release variant (`:app:bundleRelease`).
- **`policy.target_sdk` (`error`)**: Bump `targetSdk` in `build.gradle(.kts)` to meet `min_target_sdk` (default `35`).
- **`signing.present` / `signing.upload_key` (`error`)**: Verify `signingConfigs.release` and ensure the release was signed with the expected Upload Keystore.
- **`permissions.restricted` / `permissions.added` (`warning`)**:
  - If pulled in unexpectedly by a third-party dependency, add the provided `<uses-permission android:name="..." tools:node="remove" />` line to `AndroidManifest.xml`.
  - If intentionally used and already declared in Google Play Console, add it to `acknowledged_permissions` in `.playship-doctor.toml`.
- **`artifacts.symbols` (`warning`)**: Enable `ndk.debugSymbolLevel = "SYMBOL_TABLE"` (or `"FULL"`) in `buildTypes.release`.
