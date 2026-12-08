# 检查项详解与修复手册

[English](./checks.md) | [简体中文](./checks.zh-CN.md)

`playship-doctor` 的所有检查项均在本地 100% 离线执行，直接解析最终的 `.aab` 或 `.apk` 产物。

## `archive.valid`（Error）
校验文件是否为合法的 ZIP 归档，且能够成功解码 `AndroidManifest.xml`（`.aab` 解析 `base/manifest/AndroidManifest.xml` Protobuf 格式；`.apk` 解析根目录 `AndroidManifest.xml` Binary AXML 格式）。

## `signing.present`（Error）
检查正式签名文件（`META-INF/*.RSA` / `.DSA` / `.EC`），并对 `.apk` 同步检测 APK Signature Scheme v2/v3 签名块（`"APK Sig Block 42"`）。

**修复建议**：在模块 `build.gradle(.kts)` 中配置 `signingConfigs.release` 并绑定到 `buildTypes.release`。

## `signing.upload_key`（Error）
使用纯 Rust DER/PKCS#7 解析器提取 `META-INF/*.RSA/.DSA/.EC` 中的签名证书并计算 SHA-256 指纹，与 `.playship-doctor.toml` 中的 `expected_upload_key_sha256` 比对。

**修复建议**：首次配置时可运行 `playship-doctor init --from release.aab` 自动写入正确指纹；若报错不匹配，请立即核查是否误用了 debug 密钥库或其他账号的 keystore。

## `manifest.debuggable`（Error）
检测 `<application>` 上是否开启了 `android:debuggable="true"`。Google Play 会直接拒收任何可调试的正式包。

**修复建议**：检查主工程及依赖库是否硬编码了 `android:debuggable="true"`，并确认打包命令为 `:app:bundleRelease`。

## `manifest.package_name`（Error）
当配置了 `expected_package_name` 时，强制校验 Manifest 内的 `package` 与期望值完全一致，防止多 flavor / 测试环境变体误传生产包。

## `policy.target_sdk`（Error）
校验 `targetSdkVersion >= min_target_sdk`（默认 `35`，对应 Google Play 的 Android 15 强制目标 API 要求）。

**修复建议**：在模块 `build.gradle(.kts)` 的 `android.defaultConfig` 中将 `targetSdk` 升级到 `35` 或以上。

## `native.page_size_16kb`（Error）
流式读取包内所有 64 位 `.so` 库（`arm64-v8a` 与 `x86_64`，覆盖 AAB 的 `base` 与所有 dynamic feature 模块，以及 APK 的 `lib/<abi>/*.so`）的 ELF64 Header 与 Program Header Table，只要存在任意 `PT_LOAD` 段的 `p_align < 0x4000`（16 KB）即直接报错并精确列出文件路径。

**修复建议**：
1. 将 Android Gradle Plugin (AGP) 升级至 `>= 8.5.1`，NDK 升级至 `>= r28`。
2. 若仍在使用 NDK r27 或更早版本，请在 CMake/ndk-build 链接参数中加入 `-Wl,-z,max-page-size=16384`。
3. 根据报错列出的 `.so` 路径，升级对应的第三方预编译 SDK。

## `permissions.restricted`（Warning）
扫描 Google Play 16 项高危受限权限（包括 `QUERY_ALL_PACKAGES`、`MANAGE_EXTERNAL_STORAGE`、`READ_MEDIA_*`、`SCHEDULE_EXACT_ALARM`、`PACKAGE_USAGE_STATS`、`SYSTEM_ALERT_WINDOW` 等）。

**修复建议**：
- 若是被第三方 SDK 静默带入的无用权限，直接在 `AndroidManifest.xml` 中剔除：
  ```xml
  <uses-permission android:name="android.permission.READ_MEDIA_IMAGES" tools:node="remove" />
  ```
- 若业务确实需要且已在 Google Play Console 完成政策声明，可将其写入 `.playship-doctor.toml` 的 `acknowledged_permissions` 白名单中。

## `permissions.added`（Warning，仅 `diff` 模式）
对比旧版产物，列出新版中新增的每一项权限，帮助你第一时间发现升级依赖后被静默塞入的新权限。

## `size.bloat`（Warning，仅 `diff` 模式）
默认当新包体积增长 `>= +15%`（且增量 `>= 2 MiB`）或绝对增量 `>= 10 MiB` 时触发预警。可在 `.playship-doctor.toml` 的 `[size]` 段自定义阈值。

## `artifacts.symbols`（Warning，仅 AAB）与 `artifacts.mapping`（Info，仅 AAB）
检查 AAB 是否内嵌了 `BUNDLE-METADATA/com.android.tools.build.debugsymbols/`（含 `.so` 时）及 `proguard.map`。

**修复建议**：
```kotlin
buildTypes {
    release {
        isMinifyEnabled = true
        ndk {
            debugSymbolLevel = "SYMBOL_TABLE" // 或 "FULL"
        }
    }
}
```

## `policy.privacy_url`（Warning，纯离线）
当配置了 `privacy_policy_url` 时，纯离线校验其是否为公开 `https://` 网址（拦截 `http://`、`localhost`、`.local`、`.internal` 及私有内网 IP）。
