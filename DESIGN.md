# playship-doctor — 架构与产品设计文档 (v0.1.0)

> **定位**：面向 Android / Flutter / Kotlin Multiplatform 开发者的开源、零依赖、100% 离线 Google Play 上架体检 CLI 与 GitHub Action。
> **使命**：在本地打包后或 CI 流水线中 **1 秒内** 拦截 Google Play 高频拒审与线上事故，并以绝对透明的开源工程能力为 **PlayShip 桌面工作台** 建立开发者信任与自然引流。

---

## 1. 目标与非目标（Goals & Non-Goals）

### 核心目标（Goals）
1. **单二进制、零运行时依赖**：纯 Rust 编译，不依赖 Java / JDK、`bundletool`、`aapt2` 或 Python，macOS / Linux / Windows 下载即用，冷启动 < 50ms。
2. **默认 100% 离线、零凭据**：绝不要求 Google Cloud Service Account JSON，默认零出站网络请求，零遥测，可直接安全运行在任何个人电脑或企业私有 CI 中。
3. **直击 Google Play 真实高频痛点**：优先解决当下最容易导致拒审或线上事故的硬核问题（16 KB 内存页对齐、误打 debuggable、高危受限权限、Upload Key 指纹突变、Target API 政策达标、包体积异常膨胀）。
4. **原生适配 CI 与 AI Agent**：同时提供高颜值终端报告（`pretty`）、结构化 JSON（`json`）和 GitHub Actions 原生注解 + Job Summary（`github`）。
5. **中英双语一等公民**：终端输出（`--lang en|zh`）与项目文档（`README.md` / `README.zh-CN.md` / `docs/`）同步维护中英双语。
6. **与 PlayShip 桌面端物理隔离、配置互通**：独立开源仓库，绝不包含任何私有桌面端或商业化代码；但 `.playship-doctor.toml` 字段命名与 PlayShip `ProjectProfile` 保持对齐，便于用户无缝升级到桌面工作台。

### 明确非目标（Non-Goals）
- **不做 Google Play 写入/上传/发版**：不触碰 Android Publisher API、不做灰度推进、不做商店素材同步、不做 170 国定价（这些属于 PlayShip 桌面端的核心资产）。
- **不做代码级静态扫描（Lint）**：不替代 Android Lint / Detekt，只面向最终构建产物（`.aab` / `.apk`）和可选的 Gradle 元数据做“发版前最后一道关口”体检。
- **不在 CI 日志中输出广告**：严禁在非交互式终端或 `json`/`github` 输出中夹带推广文案。

---

## 2. CLI 命令与退出码契约

### 2.1 子命令设计

```bash
# 1. 对单个 AAB/APK 做全量上架体检
playship-doctor check app/build/outputs/bundle/release/app-release.aab \
  [--config .playship-doctor.toml] \
  [--format pretty|json|github] \
  [--lang en|zh] \
  [--strict]

# 2. 对比两版构建产物（权限增减、体积变化、Upload Key 指纹、SDK 变更）
playship-doctor diff prev-release.aab next-release.aab \
  [--config .playship-doctor.toml] \
  [--format pretty|json|github] \
  [--lang en|zh] \
  [--strict]

# 3. 在当前目录生成 .playship-doctor.toml 模板（可传入现有 AAB 自动预填包名与指纹）
playship-doctor init [--from app-release.aab]
```

### 2.2 退出码契约（Exit Codes）
| 退出码 | 含义 | CI 行为建议 |
| :---: | :--- | :--- |
| `0` | 全部通过（无 Error，无未豁免 Warning） | 放行 |
| `1` | 存在至少 1 项 **Error（硬阻断）** | 阻断构建/合并 |
| `2` | 无 Error，但存在未豁免 **Warning（高危预警）** | 默认仅提醒；传 `--strict` 时按失败阻断 |
| `3` | 输入错误（文件不存在、非有效 ZIP/AAB/APK、配置文件语法错误） | 报错退出 |

---

## 3. 检查项矩阵（v0.1.0 首发范围）

| ID | 检查项 | 适用产物 | 默认级别 | 检查逻辑与修复提示 |
| :--- | :--- | :---: | :---: | :--- |
| `archive.valid` | ZIP / 归档完整性 | AAB / APK | **Error** | 验证归档可读且包含有效 Manifest |
| `signing.present` | 正式签名校验 | AAB / APK | **Error** | 检测 `META-INF/*.RSA/.DSA/.EC`（APK 同步检查 v2/v3 Signing Block 存在性） |
| `signing.upload_key` | Upload Key SHA-256 核验 | AAB / APK | **Error** | 从 PKCS#7 提取签名证书 SHA-256，与配置 `expected_upload_key_sha256` 或 `diff` 旧包比对 |
| `manifest.debuggable` | 可调试标志阻断 | AAB / APK | **Error** | 拦截 `android:debuggable="true"` 误传生产包 |
| `manifest.package_name` | 包名一致性守卫 | AAB / APK | **Error** | 若配置了 `expected_package_name`，拦截多 flavor 误打错包 |
| `policy.target_sdk` | Target API 达标检查 | AAB / APK | **Error** | 核验 `targetSdkVersion >= 35`（Google Play Android 15 强制要求） |
| `native.page_size_16kb` | 16 KB 内存页对齐 | AAB / APK | **Error** | 解析所有 64 位 ELF（`arm64-v8a` & `x86_64`，覆盖 base 与全部 dynamic feature 模块）的 `PT_LOAD` 段 `p_align >= 0x4000`，精确列出未对齐的 `.so` 路径 |
| `permissions.restricted` | Google Play 受限权限 | AAB / APK | **Warning** | 标出 16 项高危受限权限（`QUERY_ALL_PACKAGES`、`PACKAGE_USAGE_STATS`、`MANAGE_EXTERNAL_STORAGE`、`READ_MEDIA_*`、`SCHEDULE_EXACT_ALARM`、`SYSTEM_ALERT_WINDOW` 等）；自动跳过 `acknowledged_permissions` 白名单，并对未确认项直接输出 `tools:node="remove"` XML 片段 |
| `permissions.added` | 较旧版新增权限 | `diff` | **Warning** | 对比旧包揪出第三方 SDK 静默带入的新权限 |
| `artifacts.symbols` | Native 调试符号缺失 | AAB | **Warning** | 含 `.so` 但未内嵌 `BUNDLE-METADATA/.../debugsymbols/` 时预警 |
| `artifacts.mapping` | 混淆 Mapping 缺失 | AAB | **Info** | 未内嵌 `proguard.map` 时提醒 |
| `size.bloat` | 包体积异常膨胀 | `diff` | **Warning** | 默认增长 `>= +15%`（且 `>= 2 MiB`）或绝对增长 `>= 10 MiB`（可在配置自定义） |
| `policy.privacy_url` | 隐私政策链接合规性（离线） | 配置项 | **Warning** | 纯离线校验已配置的隐私政策链接格式（必须为公开 `https://` 域名，拦截 `http://` / `localhost` / 内网地址） |

---

## 4. 配置文件规范（`.playship-doctor.toml`）

字段命名与 PlayShip 桌面端 `ProjectProfile` 保持一致，实现 CLI → 桌面端无缝兼容：

```toml
# Optional: guard against uploading the wrong flavor / applicationId
expected_package_name = "com.example.app"

# Optional: pin your Google Play Upload Key certificate SHA-256
expected_upload_key_sha256 = "AA:BB:CC:..."

# Optional: minimum required targetSdkVersion (default: 35)
min_target_sdk = 35

# Optional: restricted permissions already declared in Google Play Console
acknowledged_permissions = [
  "android.permission.PACKAGE_USAGE_STATS",
  "android.permission.SCHEDULE_EXACT_ALARM",
]

# Optional: bundle bloat warning thresholds for `diff`
[size]
max_delta_percent = 15.0
max_delta_mb = 10.0

# Optional: offline format & HTTPS validation (v0.1.0 is 100% offline)
privacy_policy_url = "https://example.com/privacy"
```

---

## 5. 技术架构与安全边界

### 5.1 仓库与模块划分（单一轻量 Rust Crate）

```text
playship-doctor/
├── Cargo.toml
├── LICENSE-MIT / LICENSE-APACHE
├── README.md                  # 英文主文档（顶部带 English | 简体中文 切换）
├── README.zh-CN.md            # 简体中文完整文档
├── action.yml                 # GitHub Actions Marketplace 复合 Action
├── docs/
│   ├── checks.md              # 英文检查项详解与修复手册
│   ├── checks.zh-CN.md        # 中文检查项详解与修复手册
│   └── ci-integration.md      # GitHub Actions / GitLab CI / 本地脚本集成
├── .github/workflows/
│   ├── ci.yml                 # test + clippy + fmt + rustdoc
│   └── release.yml            # 5 平台静态二进制发布 + Homebrew Tap 更新
└── src/
    ├── main.rs                # clap 参数解析与退出码映射
    ├── lib.rs                 # 库入口（便于集成测试与未来被其他 Rust 工具复用）
    ├── config.rs              # .playship-doctor.toml 加载与校验
    ├── inspect/
    │   ├── mod.rs             # 统一 ArtifactInspection 模型与 AAB/APK 自动路由
    │   ├── aab_proto.rs       # 纯 Rust aapt2 Protobuf Manifest 解码器
    │   ├── apk_axml.rs        # 纯 Rust Binary AXML Manifest 解码器
    │   ├── elf16k.rs          # 纯 Rust ELF64 16KB PT_LOAD 对齐检查器
    │   └── pkcs7.rs           # 纯 Rust DER/PKCS#7 签名证书 SHA-256 提取器
    ├── rules.rs               # 检查规则引擎、diff 引擎与修复片段生成
    ├── i18n.rs                # en / zh 双语终端文案字典
    └── render/
        ├── mod.rs
        ├── pretty.rs          # 人类可读终端表格与色彩输出（支持 NO_COLOR）
        ├── json.rs            # 稳定 JSON Schema 输出（供脚本/AI Agent 消费）
        └── github.rs          # GitHub Actions ::error/::warning + Step Summary
```

### 5.2 依赖克制与安全护栏
- **极简依赖**：`clap`、`zip`、`sha2`、`serde`、`serde_json`、`toml`（零 OpenSSL 系统库依赖，确保 Linux musl 静态编译一次通过、单二进制控制在 2–4 MB）。
- **防恶意归档与越界**：
  - `AndroidManifest.xml` 读取上限 `4 MiB`，Protobuf / AXML 递归深度上限 `32`；
  - 签名证书块上限 `1 MiB`；
  - 单个 `.so` 仅需读取 ELF Header + Program Headers（或限制上限 `64 MiB`，更优做法是只读 ELF64 header 与 program header table，速度更快、内存占用几乎为零！）；
  - 可选网络探测内置 SSRF 防护（禁止 `http://`、`localhost`、私网 IP 段）。

---

## 6. 分发渠道与 PlayShip 引流设计

1. **四大安装渠道**：
   - **GitHub Actions Marketplace**：`uses: playship-app/playship-doctor@v1`（自动下载对应平台 Release 二进制，3 秒跑完并写入 PR Summary）。
   - **Homebrew Tap**：`brew install playship-app/tap/playship-doctor`。
   - **Shell / PowerShell 一行安装脚本** + GitHub Releases 5 平台预编译包（`macos-arm64` / `macos-x64` / `linux-x64` / `linux-arm64` / `windows-x64`）。
   - **Crates.io**：`cargo install playship-doctor`。
2. **克制而高效的 PlayShip 引流策略**：
   - CLI 运行日志零广告（保持工程口碑）；仅在 `--help` 底部标注归属：`Part of PlayShip — Native Google Play Release Workbench`。
   - 中英双语 `README` 底部固定「**From CLI Preflight to Full Desktop Workbench**」板块，放 PlayShip 桌面端高清截图与清晰能力对照表（开源 CLI 负责本地/CI 体检 → PlayShip 桌面端负责一键发版与灰度、多账号矩阵、170 国 PPP 定价与多语种商店素材同步）。

---

## 7. 已拍板架构决策（v0.1.0 Finalized）

1. **仓库归属与命名**：独立 GitHub Organization（直接用现有个人账号免费创建）+ 仓库与二进制名 `playship-doctor`。
2. **产物格式支持**：`v0.1.0` 同时原生支持 **`.aab`（Protobuf Manifest）** 与 **`.apk`（Binary AXML Manifest）**，统一覆盖 16 KB ELF64 页对齐、签名指纹、受限权限与 `diff`。
3. **100% 严格零网络依赖**：`Cargo.toml` 零 HTTP/TLS 依赖，可审计验证 100% 离线；隐私政策链接仅做离线 `https://` 与公网域名校验（若未来版本引入联网可达性探测，将作为显式声明的可选功能）。
4. **开源协议**：**`MIT OR Apache-2.0`** 双协议。
