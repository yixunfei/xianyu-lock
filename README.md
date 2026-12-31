# 咸鱼锁 · Xianyu Lock

**中文** · [English](README.en.md) · [用户指南](USER_GUIDE.md) · [构建与运行](#构建与运行) · [安全反馈](SECURITY.md)

<img align="right" src="logo.png" width="104" alt="咸鱼锁图标">

咸鱼锁把文件加密、密码库、密钥管理和安全通信放在同一个工具箱里。你可以在本机加密一份合同、管理不同网站的登录信息，或在换机前验证备份能否重新打开。文件和文本加密、密码库及摘要计算可以离线使用。公共空间和在线通信会连接你选择的服务。

本项目从 [Cipher Vault Toolbox](https://github.com/yixunfei/cipher-vault-toolbox) 继续开发。这里提供 Flutter 应用、Rust 核心、原生桥和可选自托管服务的源码。需要自行构建时，请从[构建说明](#构建与运行)开始。旧项目的安装包对应旧代码。

> [!IMPORTANT]
> **已有旧版数据的用户请先备份。** 新项目的自定义格式从 V1 开始，未提供旧版自动迁移。请保留能打开原件的旧环境，在副本上验证转存。两个版本可能使用相同应用标识，请勿直接覆盖唯一可用的安装。通信双方需要匹配的版本，服务端请使用新的数据目录。[查看换机清单](USER_GUIDE.md#换机前的核对清单)

## 从一份文件开始

某些平台会阻止截图、录屏和窗口共享，屏幕上可能只有黑色区域。以下步骤可以在不开启录屏的情况下复现。建议先用虚构内容练习。

1. **找到工具。** 在首页搜索「文件加密」。桌面端可以按 Ctrl+K 或 ⌘K。选一份只包含演示文字的 `demo.txt`。
2. **另存密文。** 使用默认配置，设置并确认练习口令。将结果保存为新文件，等页面确认保存完成。保留原件。
3. **重新打开。** 从首页进入「文件解密」，选中刚保存的密文，输入相同口令，把恢复结果存到另一个位置。
4. **确认可恢复。** 用 Hash 工具分别计算原件和恢复文件的 SHA-256。文件长度和完整摘要都应相同。使用云盘时，请在接收设备上下载后再核对一次。

| 如果你想…… | 推荐入口 | 完成前请确认 |
| --- | --- | --- |
| 保存或发送一段文字 | [文本与文件加密](USER_GUIDE.md#文本与文件加密) | 保存了完整密文，能重新粘贴解密。长文本预览可能只显示开头 |
| 集中管理账号 | [密码库](USER_GUIDE.md#密码库) | 锁定再解锁后，仍能查看原条目。CSV、TSV 含明文 |
| 用设备验证取得密钥 | [指纹密钥映射](USER_GUIDE.md#指纹密钥映射) | 恢复包和恢复密钥分开保管。导出的 32 字节文件拿到即可使用 |
| 核对签名或给指定的人加密 | [密钥与签名](USER_GUIDE.md#密钥签名和收件人) | 已核对公钥指纹和用途。签名钥与收件钥用途不同 |
| 传递隐写载体 | [隐写与媒体](USER_GUIDE.md#隐写与媒体) | 已用收件人实际拿到的文件提取验证，转码可能破坏内容 |
| 与另一台设备交换消息 | [安全通信](USER_GUIDE.md#安全通信) | 双方已核对安全码。通道接受、对端接收和已读分别判断 |
| 使用 OTP、Shamir 或打开容器 | [其他工具](USER_GUIDE.md#其他工具) | 已保存恢复材料，了解导出范围。超过 64 MiB 的 FAT 文件只能导出前 64 MiB |

[完整用户指南](USER_GUIDE.md)还介绍了安全输入、文件选择、换机、找回应用内文件和常见错误处理。

## 功能与限制

| 功能 | 当前能力 | 使用边界 |
| --- | --- | --- |
| 文本加解密 | 认证加密、算法与级联配置、原生凭据及密钥句柄。文本格式 `CVTENC01` | 算法组合与输入方式受当前平台原生能力限制 |
| 文件加解密 | `CVFILE01` 分块处理、认证清单、事务写入、系统文件选择 | 大文件需要足够输出空间。失败后确认文件状态再重试 |
| 密码库 | **Password Vault v1**：创建、解锁、条目管理、原生秘密字段、CSV/TSV 导入、加密转移、主/影子视图 | 敏感操作依赖原生输入与保护能力。影子视图不构成强迫场景的安全保证 |
| 可复现密码派生 | Argon2id → HKDF → 强制 AES-256-GCM，再执行现有有序组合。支持主密码、系统认证随机因子、配置备份和独立密钥加密恢复包 | 必须备份配置。长输出不增加弱短口令的熵。Android/iOS/Windows 原生因子适配仍需真机验收。[协议与恢复说明](rust/src/password_derivation/README.md) |
| 指纹密钥映射 | 通过系统验证导出原始密钥，或加入基础口令派生另一份密钥文件或密码 | 每份文件均为可直接使用的 32 字节明文密钥。跨设备复现需用原恢复包和独立恢复密钥重新绑定 |
| 密钥与非对称工具 | ML-DSA-65 签名与验签，ECC 和 SM2 签名与收件人加密 | 密钥在原生核心生成，私钥使用口令保护导出 |
| 密码与身份辅助 | 密码/口令生成、密钥文件、Shamir 秘密拆分与恢复、OTP/身份验证器 | 当前页面使用标准 V1 格式。扩展 V1 导入尚未全部接入。当前版本不包含扫码组件，也不申请相机权限 |
| 校验工具 | Hash、HMAC、文件摘要与流式大文件校验 | Hash 不能替代带密钥的认证。HMAC 校验双方须使用相同密钥 |
| 媒体隐写 | 图片、WAV、JPEG 载体编码与解码，容量评估与失败处理 | JPEG 二次压缩可能破坏数据。鲁棒 MP4 仍为 Android 部分接入能力 |
| 文本隐写 | 实验性 IRSC-Rewrite 中英文重写载体 | 不保证不可检测。需要匹配的资源版本及完整载体文本 |
| 文本隐写：高容量子功能 | 不可见 Unicode / 可见 Base64url。通用加密后隐写、提取后解密、已有密文隐藏/提取，明文最多 1 MiB | 更易检测。字符过滤可能破坏数据。大文本明文使用普通 Flutter 内存 |
| 内容媒体与图像辅助 | PNG/WAV 内容编码解码、图片扩容与画布扩展 | 图片转单文件网页目前只提供底层服务，应用内尚无操作入口。编码与载体限制见页面提示 |
| 公共空间 | Uguu/Filebin 等上传下载工作流 | 主动访问第三方网络服务，受服务大小、有效期和可用性约束 |
| VeraCrypt 工具 | 容器检查/解锁、FAT12/16/32 浏览与导出，Windows 稳定句柄容器管理 | 不等同于全平台系统挂载。新的跨平台 VFS 尚未完整交付 |
| 安全通信 | OpenMLS 会话、配对与安全码、持久状态、发件箱/收件箱恢复。LAN、文件、信箱、中继、公开联系卡等渠道实现 | 按本机保护能力、渠道配置与准入检查开放。仍需真实设备及部署验收 |

密码运算集中在 Rust 核心。Flutter 负责界面、业务协调和平台交互。高级算法组合适合有明确需求的用户，常规操作建议保留应用默认配置。

## 平台支持

| 平台 | 当前定位 | 开发条件 |
| --- | --- | --- |
| Windows | 主要桌面开发与原生保护集成平台 | Flutter、Visual Studio C++ 桌面工具链、Windows SDK、CMake、Rust |
| Android | 包含原生安全输入、文件访问及通信接入。支持模拟器调试构建 | Android SDK/NDK、Java、对应 Rust target。部分功能需要真机确认 |
| iOS / macOS | 包含 Flutter 工程及 Apple 原生桥 | 必须在 macOS 使用 Xcode 和对应签名环境构建。功能需逐项验收 |
| Linux | 包含桌面工程 | Flutter Linux 工具链。原生保护与部分通信能力尚有限 |
| Web | 未启用 | 应用依赖本地文件、`dart:io` 与平台原生能力 |

存在平台工程或通过编译不代表所有安全能力均已验证。平台不支持必要保护时，相关敏感入口可能被禁用。

## 实现概述

- **应用层**：Flutter / Dart 构建响应式界面、路由、设置、国际化和业务状态。功能目录逐步按 `domain / application / infrastructure` 组织，界面与平台服务分别放在对应层中。
- **密码与内存层**：Rust 提供密码运算、格式解析、敏感内存及凭据句柄。原生资源有明确生命周期与释放路径，减少秘密在 Dart 堆中的复制。
- **文件与持久化层**：使用认证格式、有界处理及事务提交。密码库、通信存储与文件输出分别封装，避免界面直接承担底层存储职责。
- **通信层**：OpenMLS 负责会话协议。SQLCipher 相关存储实现持久状态。业务协调层处理配对、发送、接收、恢复及渠道准入。
- **平台层**：Android、Windows 与 Apple 原生桥提供安全输入、受保护显示、文件来源、生命周期通知等能力。缺失必要能力时拒绝敏感操作。
- **服务端**：可选 Python 标准库服务处理协调与不透明密文传送，TLS 反向代理提供公共入口和上游证书钉扎。服务不持有客户端消息解密密钥。

构建通过 `hook/build.dart` 与 `native_toolchain_rust` 集成 Rust。Dart 包名仍为 `cipher_vault_toolbox`，原生命名空间沿用现有工程标识。它们与 GitHub 仓库名独立。

## 项目结构

```text
.
├── lib/
│   ├── main.dart                     # 应用入口
│   ├── l10n/catalog/                 # 七语言 CSV 与维护元数据
│   └── src/
│       ├── app/                      # 应用装配、路由与设置
│       ├── core/                     # 编码、敏感缓冲和通用契约
│       ├── features/                 # 按业务划分的领域与实现
│       ├── services/                 # FFI、存储、安全输入与平台适配
│       ├── i18n/                     # 国际化加载与查询
│       └── ui/                       # 页面、业务界面和共享组件
├── rust/                             # Rust 核心、通信组件与必要资源
├── verification/                     # 构建依赖及运行时测试支持源码
├── android/ ios/ windows/ macos/ linux/  # 平台工程
├── darwin/                           # Apple 平台共用原生实现
├── services/                         # 可选自托管协调、密文服务与部署工具
├── hook/                             # Flutter 原生构建 hook
├── scripts/                          # 构建、测试、架构与发布检查
├── test/ integration_test/ test_driver/ # 单元、组件及设备测试
├── tool/                             # 开发用基准工具
├── pubspec.yaml / pubspec.lock       # Dart 依赖与锁定版本
└── README.md / README.en.md
```

`verification/` 中保留的若干组件虽然沿用 probe 命名，但仍被正式 Rust 依赖或运行时测试引用。不要仅根据目录名删除它们。历史规划、审查产物、构建输出和本地部署数据不属于版本化源码树。

## 构建与运行

### 环境

当前开发基线为 **Flutter 3.47.9 / Dart 3.13.7**。`pubspec.yaml` 要求 Dart `^3.13.7`。Rust 工具链由 `rust/rust-toolchain.toml` 固定为 **1.91.0**，请使用 rustup 安装对应编译器及目标平台组件。依赖锁文件应随源码一并保留。

| 场景 | 额外要求 |
| --- | --- |
| Windows 桌面 | Visual Studio 的“使用 C++ 的桌面开发”、Windows SDK、CMake、Perl（Rust/OpenSSL 原生构建） |
| Android | Android SDK、NDK、兼容 Java、设备或模拟器、对应 Rust Android target |
| Windows 上构建 Android | Git for Windows / MSYS2 的 Unix shell。构建 hook 自动发现 shell，显式 `PERL` 配置优先 |
| Apple 平台 | macOS、Xcode、对应平台 SDK。按目标配置签名与 Flutter 所需依赖 |
| 服务与部分开发检查 | Python 3.13+、Node.js。Docker 仅用于可选服务容器部署 |

Perl 需具备 `Locale::Maketext::Simple`、`ExtUtils::MakeMaker`、`Pod::Usage` 模块。Windows 桌面目标使用 `PERL` 或 `PATH` 指定的原生 Win32 Perl 构建 OpenSSL。首次原生编译需要下载依赖，耗时明显长于增量构建。

### 获取依赖并启动

首次获取源码时执行下面的命令。如果已有本地副本，从仓库根目录运行 `flutter doctor -v` 及之后的步骤。

```powershell
git clone https://github.com/yixunfei/xianyu-lock.git
cd xianyu-lock
flutter doctor -v
flutter pub get --enforce-lockfile
flutter devices
flutter run -d windows
# 或显式指定 Android 设备
# flutter run -d <device-id>
```

Windows 也可使用统一脚本入口。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cvt.ps1 doctor
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cvt.ps1 run -Device windows
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cvt.ps1 build -Target windows
```

`run_app.ps1` 默认启动 Windows，并保持交互调试会话。`r` 热重载、`R` 热重启、`d` 分离并保留应用、`q` 退出。安全输入模式切换需要完整重启应用，热重载不足以生效。

### Android 测试包与正式构建

本地设备测试使用专用脚本，默认生成按 ABI 拆分、用于本地测试的 profile 包。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build_android_test_apk.ps1
# 使用普通应用包名调试时，按设备架构选择下面一条命令
flutter build apk --debug --target-platform android-arm64 --no-pub
flutter build apk --debug --target-platform android-x64 --no-pub
```

用 `adb shell getprop ro.product.cpu.abilist` 查看设备支持的架构。ARM64 手机选 `arm64-v8a`（`android-arm64`），x86_64 模拟器选 `x86_64`（`android-x64`）。两条调试命令会写入同名的 `app-debug.apk`。需要同一个调试包兼容两者时，指定 `--target-platform android-arm64,android-x64`。组装 APK 时会逐个核对包内架构和必需的原生库。

正式发布使用 `scripts/release_windows.ps1`、`release_android_apk.ps1`、`release_android_appbundle.ps1`、`release_linux.ps1`、`release_macos.ps1`、`release_ios.ps1`，具体参数可通过 PowerShell `Get-Help` 和脚本参数区查看。

Android 正式签名从本地 `android/key.properties` 或 `CVT_ANDROID_KEYSTORE`、`CVT_ANDROID_KEYSTORE_PASSWORD`、`CVT_ANDROID_KEY_ALIAS`、`CVT_ANDROID_KEY_PASSWORD` 环境变量读取。发布流水线还要求相应校验、签名材料与 SBOM。测试包不代表通过正式发布验收。签名文件、凭据、产物和符号文件均不应提交。

## 测试与检查

### 换机与交付确认

- 停用旧设备前，请在另一台设备上用原配置、恢复包和单独保管的恢复密钥恢复映射。核对原始映射的输出。使用过组合映射的，还要用原基础口令核对组合输出。导入密码库后，请关闭并重新解锁，确认能读取原条目。
- 完整备份需要导出全部内容，并从保存目标读回，确认长度和内容都一致。只导出部分条目、无法回读或云盘仍在同步时，请保留原件。使用云盘时，请在接收设备上再检查一次。
- 本机保存发送记录后，通道可以返回接受回执。确认对方已收到或已读，分别需要对端的接收确认或已读回执。

[换机集成测试](integration_test/recovery_transfer_test.dart)默认使用两个独立目录和合成数据，覆盖原生导入、重新解锁、条目读取和两种映射输出的比对。V1 已在两台 Android x86_64 模拟器间验证，从 API 37 导出，在 API 36 导入，删除传输副本后仍能读回原条目并复现两种映射。真实设备的生物识别授权需要另行验证。

### 日常检查

优先按修改范围执行有时限的小批次测试。运行发布物料校验前，在独立的 Python 环境中执行 `python -m pip install --require-hashes --only-binary=:all: -r scripts/release-tools.txt` 安装锁定版本的工具。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_test_suite.ps1 -Suite fast -Concurrency 2 -TimeoutSeconds 1800 -IdleTimeoutSeconds 300
# 其他分组：slow / security / full
flutter analyze --no-pub
dart scripts/check_architecture.dart
node scripts/audit_i18n_placeholders.js
node scripts/maintain_i18n_catalog.js --limit 20
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/audit_release_security.ps1
```

Android 文件加密的设备回归使用独立应用 ID。运行用例前，在模拟器的 Download 目录放入内容为 `CVT` 加一个换行的 `cvt-file-crypto-source-smoke.txt`，在两次系统选择器中都选中该文件。[设备回归用例](integration_test/file_crypto_android_source_access_test.dart)

### 服务与本机验证

`scripts/test_all.ps1` 用于完整工程检查。需按场景另外运行设备、签名和真实双端交付验收。运行服务测试时请使用合成数据。

```powershell
python -m unittest discover -s scripts -p "test_*.py"
python -m unittest discover -s services/secure_ciphertext_service/tests -v
python -m unittest discover -s services/secure_rendezvous/tests -v
python -m unittest discover -s services/deploy -p "test_*.py" -v
```

回环 TLS 测试会在当前检出目录自动生成[本地测试证书](test/secure_communication/fixtures/README.md)。请勿将这些材料用于部署。[后量子互通说明](verification/post_quantum_probe/README.md)介绍了如何用 Go 与应用双向验证 ML-DSA-65 消息签名。

## 可选自托管通信服务

本地密码工具不要求启动服务。需要在线协调、信箱、中继或公开联系卡时，可使用 `services/secure_rendezvous`、`services/secure_ciphertext_service` 及 `services/deploy`。服务使用 Python 3.13+ 标准库与 SQLite，不需要外置数据库。

下面是本机开发部署示例。证书生成器提供自签名证书，公网部署需配置适用的域名、信任和证书生命周期。

```powershell
python services/deploy/generate_selfsigned_tls.py --common-name localhost --ip 127.0.0.1 --days 90 --certificate deploy_secrets/certificate.pem --key deploy_secrets/key.pem
$env:TLS_CERTIFICATE = (Resolve-Path deploy_secrets/certificate.pem).Path
$env:TLS_KEY = (Resolve-Path deploy_secrets/key.pem).Path
$env:PROXY_CERTIFICATE = $env:TLS_CERTIFICATE
$env:PROXY_KEY = $env:TLS_KEY
$env:RENDEZVOUS_PIN = (python -c "import ssl,hashlib,pathlib;print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pathlib.Path('deploy_secrets/certificate.pem').read_text())).hexdigest())")
$env:MAILBOX_PIN = $env:RENDEZVOUS_PIN
$env:BOOTSTRAP_PROVISION = '0'
docker compose -f services/deploy/compose.yaml up -d --build --wait --wait-timeout 90
python services/deploy/proxy_smoke.py --certificate deploy_secrets/certificate.pem
```

默认代理只绑定回环地址。对外服务需显式配置 `PROXY_HOST` 与证书。上游 9443/8443 保持回环绑定，统一公共入口为代理 443。后端使用 `172.31.244.0/29` 子网，若与现有网络冲突，需要同步修改编排与受信代理地址。

代理只信任受控 socket 来源，不把客户端转发头当成身份。健康检查只证明 TLS/分发活性，业务流还需 smoke 与客户端双端验证。备份使用 `backup_store.py`，恢复使用 `restore_store.py`。先查看 `--help`。恢复会退休旧能力与部分路由状态，需要按工具提示重新发放。证书、服务数据、路由授权及备份只保存在被忽略的本地位置。

## 安全边界

- 本地优先表示本地密码工作流可以离线使用。公共空间与网络通信会访问用户选择的服务。上传前由用户决定传输内容。
- Android 使用 `FLAG_SECURE`，Windows 使用窗口捕获排除等平台机制。它们无法保证抵抗管理员/root、系统被攻陷、注入或外部摄像设备。
- 原生敏感内存、句柄和锁定策略用于减少暴露面，不构成“所有秘密从不进入内存”或绝对清除保证。剪贴板、明文导入文件与导出文件需要额外保管。
- 隐写不可检测性、公共网络部署可靠性及跨平台安全一致性仍需独立验证。实验能力不应承担唯一的数据恢复责任。
- 应用非对称模块已移除 RSA。ML-DSA-65 实现与新签名协议仍待独立评审。Windows Hello 本地因子、TLS 证书工具和平台软件签名分别按各自协议验证。

## 许可与来源

项目沿用 [MIT 许可](LICENSE)，保留原项目作者 yixunfei 的署名。[Rust 核心](rust/LICENSE)及清单中标明 Apache-2.0 的组件继续使用 Apache-2.0。第三方组件按各自许可分发，参见 [OpenMLS 衍生代码](rust/secure_comm_core/src/secure_communication/openmls_provider/memory_storage/LICENSE-MIT)、[依赖说明](rust/third_party/README.md)和 [SQLCipher 相关声明](rust/third_party/sqlcipher-notices.txt)。
