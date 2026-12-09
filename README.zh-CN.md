<div align="center">

<img src="./assets/banner.svg" alt="playship-doctor banner" width="100%" />

<p>
  <a href="./README.md">English</a> · <strong>简体中文</strong>
</p>

<p>
  <a href="#30-秒快速上手">快速上手</a> ·
  <a href="#检查项一览">检查项</a> ·
  <a href="#github-actions-集成">GitHub Actions</a> ·
  <a href="#ai-编程助手集成">AI Agent</a> ·
  <a href="#从-cli-上架体检到-playship-桌面工作台">PlayShip 桌面端</a>
</p>

<p>
  在本地或 CI 中用 <strong>0.1 秒</strong> 拦截 Google Play 高频拒审与发版事故——无需 JDK、无需 <code>bundletool</code>、无需 Google Cloud 密钥，100% 纯离线运行。
</p>

</div>

<p align="center">
  <img src="./assets/terminal-demo-zh.svg" alt="playship-doctor 终端体检输出示例" width="880" />
</p>

## 为什么选择 `playship-doctor`？

辛辛苦苦打完 Release 包传到 Google Play Console，等了十分钟才被拒审——原因往往只是一个老旧 SDK 的 `.so` 没做 16 KB 对齐，或者某个依赖库悄悄塞进了一条高危权限。`playship-doctor` 在 Gradle 打包之后加上一道 **0.1 秒纯离线安全门禁**。

| 能力对比 | `playship-doctor` | `bundletool` / `aapt2` | 直接传 Play Console |
| :--- | :---: | :---: | :---: |
| **启动与扫描耗时** | **~0.1 秒** | 2–5 秒（JVM 冷启动） | 5–15 分钟（上传 + 处理） |
| **运行时依赖** | **零依赖（单文件二进制）** | JDK + Android SDK | 需联网 + 开发者账号凭据 |
| **16 KB ELF64 页对齐** | **内置（`arm64-v8a` & `x86_64`）** | 需手写 `readelf` 脚本 | 上传后才提示拒审 |
| **受限权限与 XML 修复** | **内置（直接给 `tools:node="remove"`）** | 仅导出原始 Manifest | 审核阶段才发警告 |
| **100% 离线与零凭据** | **是（`Cargo.toml` 零网络库）** | 是 | 否 |
| **GitHub Actions PR 摘要** | **原生支持（`--format github`）** | 需自行拼装脚本 | 不支持 |

## 在发版流水线中的位置

```mermaid
flowchart LR
    A["Gradle 打包<br/>(.aab / .apk)"] --> B["playship-doctor<br/>(0.1s · 100% 离线)"]
    B --> C{"体检是否通过?"}
    C -- "存在错误 (exit 1)" --> D["阻断 CI / 本地即刻修复<br/>(精准 .so 路径与 XML 片段)"]
    C -- "通过 (exit 0)" --> E["Google Play Console<br/>或 PlayShip 桌面工作台"]
```

## 30 秒快速上手

### 1. 安装

```bash
# 通过 Cargo 从源码安装
cargo install playship-doctor

# 或通过 Homebrew 安装（macOS / Linux）
brew install playship-app/tap/playship-doctor

# 或直接从 GitHub Releases 下载 macOS / Linux / Windows 预编译单文件
```

### 2. 跑通第一次体检

```bash
playship-doctor check app/build/outputs/bundle/release/app-release.aab --lang zh
```

同样原生支持 `.apk`（内置纯 Rust Binary AXML 解码器）：

```bash
playship-doctor check app/build/outputs/apk/release/app-release.apk --lang zh
```

### 3. 一键锁定当前项目配置

基于现有的正常正式包自动生成 `.playship-doctor.toml`，自动填入 `expected_package_name`、Upload Key SHA-256 指纹，并列出已检出的受限权限供核对：

```bash
playship-doctor init --from app/build/outputs/bundle/release/app-release.aab --lang zh
```

### 4. 新旧版本差异对比（`diff`）

发版前对比上一版生产包，第一时间揪出包体积异常膨胀、第三方 SDK 静默引入的新权限、或签名密钥变化：

```bash
playship-doctor diff releases/prev-release.aab app/build/outputs/bundle/release/app-release.aab --lang zh
```

### 5. 常用参数组合

```bash
# 输出英文报告
playship-doctor check app-release.aab --lang en

# 输出稳定结构化 JSON（供脚本或 AI Agent 消费）
playship-doctor check app-release.aab --format json

# 严格模式：存在未豁免 Warning 时返回退出码 2 阻断 CI
playship-doctor check app-release.aab --strict --lang zh
```

## 检查项一览

| 检查项 ID | 产物 | 级别 | 拦截问题 |
| :--- | :---: | :---: | :--- |
| `archive.valid` | AAB / APK | **Error** | 损坏的 ZIP 归档或缺失/无法解码的 `AndroidManifest.xml` |
| `signing.present` | AAB / APK | **Error** | 未签名产物（检查 `META-INF/*.RSA/.DSA/.EC` 与 APK v2/v3 签名块） |
| `signing.upload_key` | AAB / APK | **Error** | Upload Key SHA-256 指纹与配置项不匹配（防止误用 debug 或错误账号密钥） |
| `manifest.debuggable` | AAB / APK | **Error** | 误将 `android:debuggable="true"` 打入正式包 |
| `manifest.package_name` | AAB / APK | **Error** | 多 flavor 场景下误打包名不符的变体 |
| `policy.target_sdk` | AAB / APK | **Error** | `targetSdkVersion` 低于 Google Play 强制要求（默认 `>= 35`） |
| `native.page_size_16kb` | AAB / APK | **Error** | 64 位 `.so` 库（`arm64-v8a` / `x86_64`）ELF64 `PT_LOAD p_align < 16 KB` |
| `permissions.restricted` | AAB / APK | **Warning** | 16 项 Google Play 高危受限权限，并直接给出 `tools:node="remove"` 剔除代码 |
| `permissions.added` | `diff` | **Warning** | 相比上一版本新增的权限（揪出第三方 SDK 静默引入的权限） |
| `size.bloat` | `diff` | **Warning** | 包体积异常膨胀（默认 `>= +15%` 且 `>= 2 MiB`，或绝对增长 `>= 10 MiB`） |
| `artifacts.symbols` | AAB | **Warning** | 包含 Native `.so` 但未内嵌调试符号（`BUNDLE-METADATA/.../debugsymbols`） |
| `artifacts.mapping` | AAB | **Info** | 未检测到内嵌 `proguard.map` 混淆映射表 |
| `policy.privacy_url` | 配置项 | **Warning** | 纯离线校验 `privacy_policy_url` 是否为公开 `https://` 域名 |

完整规则说明与修复方案请参阅 [docs/checks.zh-CN.md](./docs/checks.zh-CN.md)。

## GitHub Actions 集成

在任意 Android / Flutter / Kotlin Multiplatform 工作流中加入 5 行 YAML，即可在 PR 中自动输出原生错误注解与 Markdown 体检摘要表：

```yaml
- name: Google Play 上架前体检
  uses: playship-app/playship-doctor@v0.1.0
  with:
    artifact: app/build/outputs/bundle/release/app-release.aab
    lang: zh
    strict: "true"
```

更多 `diff` 对比模式、GitLab CI 与本地 Gradle 钩子示例请参阅 [docs/ci-integration.md](./docs/ci-integration.md)。

## AI 编程助手集成

如果你正在使用 **Claude Code**、**Cursor**、**Codex** 或 **Gemini** 开发 Android / Flutter 应用，本仓库已内置标准 Agent Skill（[`skills/playship-doctor/SKILL.md`](./skills/playship-doctor/SKILL.md)）可直接加载；也可以将下面这段规则加入 `CLAUDE.md` 或 `.cursorrules`，让 AI 每次打完 Release 包自动做一遍 Google Play 离线自检：

<details>
<summary>展开复制 <code>CLAUDE.md</code> / <code>.cursorrules</code> 规则片段</summary>

```markdown
## Android 发版产物自检
每次构建完 release `.aab` 或 `.apk` 后，必须运行：
`playship-doctor check <产物路径> --format json`
若 `summary.errors > 0`，必须先修复 16 KB 对齐、签名、targetSdk 或非预期受限权限问题，再汇报构建完成。
```

</details>

## 配置文件与退出码

运行 `check` 或 `diff` 时会自动加载当前目录下的 `.playship-doctor.toml`（也可通过 `--config <路径>` 指定）。

<details>
<summary>展开查看完整 <code>.playship-doctor.toml</code> 配置模板</summary>

```toml
# 防止多 flavor 误传错包名
expected_package_name = "com.example.app"

# 锁定 Google Play Upload Key 证书 SHA-256 指纹
expected_upload_key_sha256 = "AA:BB:CC:..."

# 最低 targetSdkVersion 要求（Google Play 默认：35）
min_target_sdk = 35

# 已在 Google Play Console 完成政策声明的受限权限白名单
acknowledged_permissions = [
  "android.permission.SCHEDULE_EXACT_ALARM",
]

# 纯离线校验隐私政策链接是否为公开 HTTPS 网址
privacy_policy_url = "https://example.com/privacy"

# `playship-doctor diff` 包体积膨胀预警阈值
[size]
max_delta_percent = 15.0
max_delta_mb = 10.0
```

</details>

| 退出码 | 含义 |
| :---: | :--- |
| `0` | 检查通过（无 Error；未启用 `--strict` 时允许存在 Warning） |
| `1` | 存在至少 1 项 **Error**（硬阻断，建议直接中断 CI） |
| `2` | 无 Error，但在启用 `--strict` 时存在未豁免 **Warning** |
| `3` | 输入错误（文件不存在、非有效 ZIP/AAB/APK 或 TOML 语法错误） |

## 安全与隐私承诺

- **严格零网络依赖**：可直接审计 `Cargo.toml`——依赖树中不包含任何 HTTP、TLS 或遥测库。
- **有界流式解析**：Manifest、签名证书均有严格读取上限；16 KB 检测仅流式读取 ELF64 Header 与 Program Header Table，无需将整颗 `.so` 解压进内存。

## 从 CLI 上架体检到 PlayShip 桌面工作台

`playship-doctor` 由 **PlayShip** 团队开源维护，专注解决本地与 CI 的纯离线发版体检。

如果你希望在发版、定价和商店运营环节同样摆脱繁琐的网页后台，[**PlayShip 桌面工作台**](https://playship.kardlab.site)（[GitHub Releases](https://github.com/playship-app/playship)，首发支持 macOS Apple Silicon & Intel）与本工具共享同一套项目配置规范：

| 核心能力 | `playship-doctor`（开源 CLI） | PlayShip 桌面工作台 |
| :--- | :---: | :---: |
| 离线 `.aab` / `.apk` 体检与 16 KB 对齐检查 | ✅ | ✅ |
| CI / GitHub Actions PR 注解与双包对比 | ✅ | — |
| 多轨道发版、灰度推进、暂停与恢复 | — | ✅ |
| 170 国家/地区 PPP 购买力定价与批量同步 | — | ✅ |
| 多语种商店文案、多设备截图差异同步 | — | ✅ |
| 多开发者账号 / 多应用矩阵隔离管理 | — | ✅ |

## 开源协议

采用 [MIT License](./LICENSE-MIT) 与 [Apache License, Version 2.0](./LICENSE-APACHE) 双协议授权，你可以任选其一使用。
