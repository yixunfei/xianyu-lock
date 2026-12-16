# 离线后量子互通与文件清单验签

此目录验证后量子签名和收件人加密的候选协议。Rust 和 Go 分别实现封装、开封和签名验证。两端都能读取冻结样本，也能交换本次运行新生成的对象。固定种子和仅供测试的写入代码位于 Rust 集成测试与 Go 的 `_test.go` 中。仓库中的全部样本使用公开测试材料。应用的收件人写入仍使用原格式。

## 复现

项目根目录执行以下命令。需要项目指定的 Rust 1.91.0、Go 1.27、Python 3 和 Flutter SDK。Python 使用标准库。每次交换使用独立临时目录。

```powershell
python verification/post_quantum_probe/check.py
python verification/post_quantum_probe/check.py --managed
flutter test --no-pub test/post_quantum_legacy_recovery_test.dart
```

用项目工具单独验证 Go 写出的分离文件清单。验签方应从独立可信渠道取得完整签名 KID。下例中的值仅属于公开样本。

```powershell
$d = 'verification/post_quantum_probe/fixtures'
./scripts/cvt.ps1 verify-pq-file -SignedFile "$d/message.txt" -SignerPublicKey "$d/signer.der" -SignerKid f2bf520ec4f802b447dbe24e6afea997eed1a8adb3e87559f577b61d61a50dd5 -FileSignature "$d/manifest.cvtsig"
```

命令先验证 RFC 9881 DER SPKI、KID 与清单签名，再流式计算原文件的 SHA-512。完整匹配返回 0，输入错误或认证失败返回非零。文件限额为 256 MiB。它验证所读文件字节与钉住的签名公钥之间的关系。发送者实名、签署时间和撤销状态需要单独的可信记录。

## 应用中的 ML-DSA-65 消息与信封签名

本次应用 Rust/Cargo.lock SHA-256 为 `97a9f64897d08d0d7eb228e95b2ad31da01ba952aa876ccd931479b6417dbb29`。应用的「非对称工具 → 生成密钥」可显式选择 ML-DSA-65。原生算法 ID 为 5，已退役的 RSA ID 0 会被拒绝。签名私钥驻留在 Rust 句柄内；公钥采用 RFC 9881 SPKI，加密备份使用原生 Argon2id／XChaCha20-Poly1305 容器包装 PKCS#8 种子。密钥目录为 `asymmetric_keys_v1/catalog_v1.json`，曲线为空，位数字段取 0 表示固定参数集。新密钥目录不会读取或重写原来的密钥目录清单和 PEM 文件。模块访问策略继续从其原有的独立设置文件加载。当前仅在 Windows x64 验证了加密备份恢复。[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)

应用签名 JSON 的格式为 `cipher_vault_managed_signature_v1`，版本 4，算法 `ml_dsa_65`，套件 `ML-DSA-65`。用途为 `message` 或 `envelope`，签名者指纹 `publicKeyFingerprint` 由下节的签名 KID 编成 64 位小写十六进制，`signature` 是 3309 字节签名的规范 Base64。验证端以调用场景决定预期用途，再用本地选定公钥重算指纹。七个字段各出现一次，允许调整字段顺序和 JSON 排版空白；重复成员、非规范字符串转义及额外字段会被拒绝。纯 ML-DSA-65 对以下固定长度语句签名，context 为 ASCII `CVT/managed-signature/ML-DSA-65/v1`。

| 字段 | 顺序编码 |
| --- | --- |
| 前缀 | ASCII `CVT/managed-signature/v1` |
| 用途 | 单字节 01 为消息，02 为信封 |
| 签名者 | 64 字节 ASCII 小写十六进制 KID |
| 原文长度 | 无符号大端 u64 |
| 原文摘要 | SHA-512 原始 64 字节。信封原文为现有带域和长度的信封签名输入 |

`check.py --managed` 在临时目录交换新签名。Go 写、应用验签使用公开测试钥；应用写、Go 验签使用本次运行在原生核心随机生成的钥匙。跨进程只传递公钥和签名。Go 生成的冻结样本是 `go-managed-signature.json`，分离文件清单命令验证的对象则使用下节的 `CVTPQFS1` 格式。

## 候选字节布局

以下两个 magic 均为独立评审样本专用。整数为大端。记 `F(a,b,…)` 为对每一项写入四字节长度后写入其原字节并顺序拼接。标签用 ASCII，外部上下文为空。KID 为 SHA-256(F(`CVT/KID/1`, 用途, 算法, 规范原始公钥))，收件用途和算法分别为 `recipient`、`X-Wing`，签名用途和算法分别为 `signer`、`ML-DSA-65`。

| 签名交付对象字段 | 编码和约束 |
| --- | --- |
| 前缀 P，94 字节 | `CVTPQPR1`、版本 01、文件用途 02、实验套件 FF01、16 字节随机对象 ID、32 字节收件 KID、强制签名 01、32 字节签名 KID、分块档 01 |
| W，1168 字节 | X-Wing enc 1120 字节，HPKE Base 对随机 32 字节 DEK 的单次 Seal 48 字节。KEM/KDF/AEAD 为 647A/0002/0002，info 为 F(`CVT/probe/wrap`, P)，AAD 为 F(P, 空) |
| 头摘要 H | SHA-384(F(`CVT/probe/header`, P, W, 空)) |
| 记录密钥与 AAD | 对角色 `manifest`、`chunk`、`end` 分别以 H 为 HKDF-SHA384 salt，DEK 为 IKM，info 为 F(`CVT/probe/key`, 角色, H)，输出 32 字节。AAD 为 F(`CVT/probe/record`, 角色, H, u32 索引, 块数编码)。清单的块数编码为空，其他记录使用 u32 块数。此探针限定 0 或 1 个内容块，各角色密钥仅使用一次，GCM nonce 为 12 字节零 |
| 清单及正文 | 加密清单包含 u32 真实长度、u32 块数和固定元数据 `fixture.txt\0text/plain\0`，其中 \0 为一个零字节。非空文件跟随一个独立 AES-256-GCM 内容记录。空文件省略该记录。每个 GCM 标签为 16 字节 |
| 结束记录 | 对真实长度、块数和前述全部有序密文记录的 SHA-512 加密。空文件也必须提供 |
| 交付签名 | 纯 ML-DSA-65，context 为 `CVT/probe/delivery/1`，消息为 F(`CVT/probe/signed`, P, H, SHA-512(全部密文记录含结束记录))。尾部恰好 3309 字节。接收者从本地独立取得预期两把公钥并要求已签名文件。只有所有检查通过才返回内容 |

独立文件清单开头为 ASCII `CVTPQFS1`，后接版本 01、用途 01、套件 FF01、32 字节签名 KID、u64 文件字节数和 64 字节原文 SHA-512。纯 ML-DSA-65 对这 116 字节签名，context 为 `CVT/probe/file-manifest/1`，签名恰好 3309 字节。固定清单长度和用途使文件清单、交付信封不能互换。接收端拒绝尾随字节。

## 向量与候选库

| 项目 | 可复核证据 |
| --- | --- |
| X-Wing | `fixtures/xwing-11.txt` 来自草案 -11 附录 C 的全部三组。列依次为 seed、eseed、公钥 SHA-256、enc SHA-256、共享秘密。测试按种子重新生成全部字节，执行确定性封装和解封。[草案原文](https://www.ietf.org/archive/id/draft-connolly-cfrg-xwing-kem-11.txt) |
| ML-KEM-768 与 ML-DSA-65 | 两份 keyGen 文件各含 tgId 2 的 tcId 26–50，列为 tcId、种子、标准公钥与展开私钥的 SHA-256。ML-KEM 使用 d 接 z。NIST 源文件 SHA-256 分别为 `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713`、`d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c`。[FIPS 203 ACVP](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-keyGen-FIPS203) · [FIPS 204 ACVP](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-keyGen-FIPS204) |
| 两种实现 | Rust 锁定 hpke 0.14.0、x-wing 0.1.1、ml-kem 0.3.4、ml-dsa 0.1.2，KEM 和签名启用 zeroize。Go 1.27.3 使用标准库 crypto/hpke 和 crypto/mldsa。正反向均用随机对象 ID、DEK、HPKE 封装和随机化签名。私钥输入分别为确定的 32 字节测试种子 |
| 异常输入 | 用例覆盖非法 ML-KEM 公钥编码、头字段和 KID 改动、剥离签名、截断、尾随、损坏的包装和记录、空内容、恰好 256 KiB 的内容。另有用例对损坏记录重新签名，要求正确外签也不能使损坏对象通过。Go 的文件接收用例专门校验约定的合成消息 |
| 实现差异 | X25519 公钥分量全零时，hpke 0.14.0 的 setup_sender 成功，Go 的 NewSender 返回错误。hpke 0.14.0 的 DeriveKeyPair 使用 HPKE-PQ 带标签的 SHAKE 派生，与 X-Wing -11 §5.6 的 SHAKE256(ikm,32) 输出不同。两端固定直接导入恰好 32 字节的原始种子。双方在发端对收件公钥、在收端对临时公钥检查 X25519 小阶分量，用公开固定标量的 X25519 运算拒绝全零结果。测试覆盖 0、1 及其高位别名，底层差异用例继续保留。[RFC 7748](https://www.rfc-editor.org/rfc/rfc7748#section-6.1) |
| 审阅范围 | hpke、x-wing、ml-dsa 的许可为 MIT 或 Apache-2.0。x-wing 与 ml-dsa 的该版本 README 声明缺少独立审计，hpke README 引用的是对 0.8 版的内部审查。生产采纳需核对当前实现、编译目标和传递依赖的审计与许可证。测试样本中的密钥驻留和清理不作为产品秘密边界证据 |

## 原语复验与主机测量

额外的原语检查使用 FIPS 203 encapDecap 的 tgId 2、tcId 26–28，以及 FIPS 204 纯签名的外部接口。验签输入取自 sigGen 的 tgId 3/tcId 32、tgId 15/tcId 213 和 sigVer 的 tgId 3/tcId 31–33，覆盖非空 context、有效签名、损坏的提示向量和被改动的消息。三份 NIST internalProjection.json 的 SHA-256 依次为 `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055`、`ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6`、`4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a`。测试资料仅保留这些用例所需的公开输入与预期结果。[ML-KEM encapDecap](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-KEM-encapDecap-FIPS203) · [ML-DSA sigGen](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigGen-FIPS204) · [ML-DSA sigVer](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files/ML-DSA-sigVer-FIPS204)

复核时取得的 NIST potential updates 表 SHA-256 为 FIPS 203 `edf899c89762449f43d7713883caeefc2e4ae9ae98d5a76b339547db22cb3ac7`、FIPS 204 `5bc93ce63bc647e6d1d456cb2d3a171426c15aca4a7a0e0edd40d08b7a34c793`。候选 Cargo.lock SHA-256 为 `da86ec5212b3f26fa98659e3225b5ab92c42d88f5b6f6df06982a22b14087ff3`。首轮曾按包名和锁定版本查询 OSV，81 个 crates.io 包当时均未返回公告。本轮探针将已锁定的 x25519-dalek 3.0.0 增列为直接开发依赖。Cargo 元数据中可见 MIT、Apache-2.0、BSD 和 Unicode-3.0 等许可，最终分发清单仍须按实际产物核对。[FIPS 203 发布页](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204 发布页](https://csrc.nist.gov/pubs/fips/204/final)

Windows x64、Ryzen 9 7950X、Go 1.27.3，以 QueryPerformanceCounter 对每项采样 200 次。在 `go` 子目录运行 `go test -run '^$' -bench '^BenchmarkProvider$' -benchtime=200x -count=1`。下列数据来自单次开发机测量；HPKE 包裹与解包包括建上下文和处理 32 字节 DEK。另一次关闭 Go 的 AES、AVX2、PCLMULQDQ CPU 特性选择后，四项互通测试均通过。

| 耗时（微秒） | p50 | p95 |
| --- | ---: | ---: |
| X-Wing 密钥生成 | 80.2 | 120.8 |
| HPKE 包裹 | 109.8 | 170.0 |
| HPKE 解包 | 83.1 | 133.1 |
| ML-DSA-65 密钥生成 | 184.0 | 479.3 |
| ML-DSA-65 签名 | 380.2 | 1216 |
| ML-DSA-65 验签 | 126.5 | 180.1 |

## V1 格式与生产准入

`legacy-*`、`legacy.cvtrcp` 和 `legacy.cvfile` 保留开发版样本，用于确认 V1 拒绝旧格式。当前版收件人文件、文本、密码库和签名各有独立的往返测试。历史验证数据仅适用于当时的构建。

| 入口 | 验证内容 | 存储及平台 |
| --- | --- | --- |
| 密钥目录 | 新目录 `asymmetric_keys_v1/catalog_v1.json` 及关联的 PEM。公私钥取用时，将原生解析的完整指纹和算法元数据与所选条目比对。恢复错配测试保留文件摘要正确的条件 | 应用支持目录，Windows x64 回归 |
| 通信 | 产品 provider 当前只返回经典 MLS 套件。设备证书上限 512 字节，二维码 2048 字节，签名槽 64 字节。单个 ML-DSA-65 签名长 3309 字节 | 通信持久库、设备及传输另行验收 |

本轮基线为 f8636155 的既有未提交工作树。Windows x64 已执行双实现互通，产品 Rust 工作区 889 项测试通过。产品全量 Flutter 测试通过 3451 项、跳过 4 项，同次运行产生的签名由 Go 标准库成功验证。Android 使用 NDK 28.2.13676358、API 24 链接 ARM64 和 x86_64 探针测试程序。Android API 37 的 x86_64 模拟器实际执行通过 5 项 ACVP 和 9 项互通、解析及篡改测试。此前的独立探针在 iOS ARM64、macOS ARM64 目标上执行过 `cargo check --locked --all-targets`。Apple 链接与真机、Android 真机性能、长寿命原生句柄、跨设备备份恢复、完整多块迁移、签名信任目录和独立协议评审仍待完成。现有应用发布还受凭据边界检查阻断。

本轮 Android ARM64 调试 APK 的 SHA-256 为 `4165b2707e216e54fca2d596b35193f36cb125517d0179050aa8d742df5e5c4a`。自该 APK 提取的 `lib/arm64-v8a/libcipher_vault_crypto_core.so` 的 SHA-256 为 `6c866c6ed41a8540f907036d9bc55c23da934cb831d5fec07be0e88bc99e18c9`。在 Android API 37 x86_64 模拟器的 `libndk_translation` 环境加载包内 ARM64 库，实测原生 ABI 拒绝 RSA ID 0，生成 ML-DSA-65 密钥，对合成消息签验、拒绝被篡改的签名并释放句柄。Android ARM64 真机与正式签名包须独立验收。

2026-12-04 的凭据审计在 26 个文件报告 68 项。按责任模块归属，密文文本原生适配器 2 项、安全通信 59 项、VeraCrypt 创建工作者 5 项、秘密操作服务 2 项。按规则统计为原始句柄越出已审桥 52 项、工作 isolate 原始句柄 7 项、在适配器外收养整数句柄 7 项、句柄 JSON 序列化 2 项。运行 `dart scripts/check_credential_boundary.dart` 可得到逐路径与行号。
