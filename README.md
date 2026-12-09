<div align="center">

<img src="./assets/banner.svg" alt="playship-doctor banner" width="100%" />

<p>
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="#30-second-quick-start">Quick Start</a> ·
  <a href="#what-it-checks">Checks</a> ·
  <a href="#github-actions">GitHub Actions</a> ·
  <a href="#ai-coding-agents">AI Agents</a> ·
  <a href="#from-cli-preflight-to-full-desktop-workbench">PlayShip Desktop</a>
</p>

<p>
  Catch Google Play rejections and release accidents in <strong>0.1 seconds</strong> — locally or in CI — with zero JDK, zero <code>bundletool</code>, and zero Google Cloud credentials.
</p>

</div>

<p align="center">
  <img src="./assets/terminal-demo-en.svg" alt="playship-doctor terminal output" width="880" />
</p>

## Why `playship-doctor`?

Uploading an `.aab` to Google Play Console just to wait 10 minutes and get rejected for a 4 KB native library or a transitive SDK permission is painful. `playship-doctor` puts a **0.1-second offline safety gate** right after your Gradle build.

| Capability | `playship-doctor` | `bundletool` / `aapt2` | Play Console Upload |
| :--- | :---: | :---: | :---: |
| **Cold start & scan time** | **~0.1 s** | 2–5 s (JVM startup) | 5–15 min (upload + process) |
| **Runtime dependencies** | **None (single binary)** | JDK + Android SDK | Internet + Service Account |
| **16 KB ELF64 page alignment** | **Built-in (`arm64-v8a` & `x86_64`)** | Manual `readelf` script | Late rejection after upload |
| **Restricted permissions + XML fix** | **Built-in (`tools:node="remove"`)** | Raw manifest dump only | Late policy warning |
| **100% offline & zero credentials** | **Yes (zero HTTP crates)** | Yes | No |
| **GitHub Actions PR Summary** | **Native (`--format github`)** | DIY scripting | No |

## How It Fits Into Your Release Pipeline

```mermaid
flowchart LR
    A["Gradle Build<br/>(.aab / .apk)"] --> B["playship-doctor<br/>(0.1s · 100% Offline)"]
    B --> C{"Checks Pass?"}
    C -- "Error (exit 1)" --> D["Block CI / Fix Locally<br/>(Exact .so path & XML snippet)"]
    C -- "Pass (exit 0)" --> E["Google Play Console<br/>or PlayShip Desktop"]
```

## 30-Second Quick Start

### 1. Install

```bash
# Install from source via Cargo
cargo install playship-doctor

# Or install via Homebrew (macOS / Linux)
brew install playship-app/tap/playship-doctor

# Or download a prebuilt binary (macOS / Linux / Windows) from GitHub Releases
```

### 2. Run Your First Check

```bash
playship-doctor check app/build/outputs/bundle/release/app-release.aab
```

Works identically on `.apk` files too (with a built-in pure-Rust Binary AXML decoder):

```bash
playship-doctor check app/build/outputs/apk/release/app-release.apk
```

### 3. Pin Your App Config in One Command

Generate `.playship-doctor.toml` pre-filled with your `applicationId`, Upload Key SHA-256 fingerprint, and any detected restricted permissions:

```bash
playship-doctor init --from app/build/outputs/bundle/release/app-release.aab
```

### 4. Catch Regressions Between Releases (`diff`)

Compare a new candidate build against your previous production release to spot unexpected size bloat, silent SDK permission additions, or Upload Key mismatches:

```bash
playship-doctor diff releases/prev-release.aab app/build/outputs/bundle/release/app-release.aab
```

### 5. Switch Language or Output Format

```bash
# Simplified Chinese output
playship-doctor check app-release.aab --lang zh

# Machine-readable JSON (for scripts & AI agents)
playship-doctor check app-release.aab --format json

# Treat warnings as CI failures (exit code 2)
playship-doctor check app-release.aab --strict
```

## What It Checks

| Check ID | Artifact | Severity | What It Catches |
| :--- | :---: | :---: | :--- |
| `archive.valid` | AAB / APK | **Error** | Corrupt ZIP or missing/unreadable `AndroidManifest.xml` |
| `signing.present` | AAB / APK | **Error** | Unsigned release artifacts (`META-INF/*.RSA/.DSA/.EC` or APK v2/v3 signing block) |
| `signing.upload_key` | AAB / APK | **Error** | Upload Key SHA-256 mismatch against `.playship-doctor.toml` pin |
| `manifest.debuggable` | AAB / APK | **Error** | `android:debuggable="true"` accidentally left enabled |
| `manifest.package_name` | AAB / APK | **Error** | Wrong Gradle flavor / `applicationId` built by mistake |
| `policy.target_sdk` | AAB / APK | **Error** | `targetSdkVersion` below Google Play requirement (default `>= 35`) |
| `native.page_size_16kb` | AAB / APK | **Error** | 64-bit `.so` libraries (`arm64-v8a` / `x86_64`) with ELF64 `PT_LOAD p_align < 16 KB` |
| `permissions.restricted` | AAB / APK | **Warning** | 16 high-risk Play restricted permissions, with `tools:node="remove"` XML snippets |
| `permissions.added` | `diff` | **Warning** | New permissions silently introduced by third-party SDKs vs. previous release |
| `size.bloat` | `diff` | **Warning** | Abnormal bundle size growth (`>= +15%` & `>= 2 MiB`, or `>= +10 MiB`) |
| `artifacts.symbols` | AAB | **Warning** | Native `.so` present without embedded debug symbols (`BUNDLE-METADATA/.../debugsymbols`) |
| `artifacts.mapping` | AAB | **Info** | Missing embedded `proguard.map` |
| `policy.privacy_url` | Config | **Warning** | Offline validation that `privacy_policy_url` is a public `https://` URL |

Read the complete rule explanations and fix recipes in [docs/checks.md](./docs/checks.md).

## GitHub Actions

Drop 5 lines into any Android / Flutter / Kotlin Multiplatform workflow to get PR annotations and a Markdown Job Summary automatically:

```yaml
- name: Google Play Pre-Release Doctor
  uses: playship-app/playship-doctor@v0.1.0
  with:
    artifact: app/build/outputs/bundle/release/app-release.aab
    strict: "true"
```

See [docs/ci-integration.md](./docs/ci-integration.md) for `diff` mode, GitLab CI, and local Gradle hook recipes.

## AI Coding Agents

Using **Claude Code**, **Cursor**, **Codex**, or **Gemini** to build Android or Flutter apps? This repository ships a ready-to-use Agent Skill at [`skills/playship-doctor/SKILL.md`](./skills/playship-doctor/SKILL.md) — or add the rule below to your `CLAUDE.md` / `.cursorrules` so your agent runs an offline Google Play preflight check after every release build:

<details>
<summary>Copy-pasteable <code>CLAUDE.md</code> / <code>.cursorrules</code> snippet</summary>

```markdown
## Android Release Verification
After building any release `.aab` or `.apk`, run:
`playship-doctor check <artifact-path> --format json`
Do not consider a release build ready if `summary.errors > 0`. Fix any 16 KB alignment,
signing, targetSdk, or unintended restricted permission findings before finishing.
```

</details>

## Configuration & Exit Codes

`playship-doctor` auto-loads `./.playship-doctor.toml` if present (or pass `--config <path>`).

<details>
<summary>View full <code>.playship-doctor.toml</code> reference</summary>

```toml
# Guard against uploading the wrong flavor / applicationId
expected_package_name = "com.example.app"

# Pin your Google Play Upload Key certificate SHA-256
expected_upload_key_sha256 = "AA:BB:CC:..."

# Minimum required targetSdkVersion (Google Play default: 35)
min_target_sdk = 35

# Restricted permissions already declared in Google Play Console
acknowledged_permissions = [
  "android.permission.SCHEDULE_EXACT_ALARM",
]

# Offline HTTPS & public-domain format check
privacy_policy_url = "https://example.com/privacy"

# Bundle bloat warning thresholds for `playship-doctor diff`
[size]
max_delta_percent = 15.0
max_delta_mb = 10.0
```

</details>

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Passed (no errors; warnings allowed unless `--strict` is set) |
| `1` | One or more **Error** findings (hard blocker) |
| `2` | No errors, but one or more **Warning** findings when `--strict` is enabled |
| `3` | Invalid CLI input, missing/corrupt archive, or invalid config file |

## Security & Privacy Guarantees

- **Zero network dependencies**: Inspect `Cargo.toml` yourself — there are no HTTP, TLS, or telemetry crates anywhere in the dependency tree.
- **Bounded parsing**: Manifests, certificates, and ELF64 program headers are read with strict size and recursion caps (only ELF headers are streamed from `.so` entries, avoiding full decompression into RAM).

## From CLI Preflight to Full Desktop Workbench

`playship-doctor` is open-source and maintained by the **PlayShip** team. It covers local and CI preflight checks completely offline.

When you want a native macOS desktop workbench (Apple Silicon & Intel) for the rest of your Google Play release workflow, [**PlayShip Desktop**](https://playship.kardlab.site) ([GitHub Releases](https://github.com/playship-app/playship)) builds on the exact same configuration schema:

| Capability | `playship-doctor` (Open Source CLI) | PlayShip Desktop Workbench |
| :--- | :---: | :---: |
| Offline `.aab` / `.apk` preflight & 16 KB check | ✅ | ✅ |
| CI / GitHub Actions PR annotations & diff | ✅ | — |
| Multi-track release rollout, halt & resume | — | ✅ |
| 170-region PPP pricing calculator & batch sync | — | ✅ |
| Multi-locale store listing & screenshot diff sync | — | ✅ |
| Multi-account / multi-app matrix management | — | ✅ |

## License

Dual-licensed under either of [MIT License](./LICENSE-MIT) or [Apache License, Version 2.0](./LICENSE-APACHE), at your option.
