# 可复现密码派生 v1

入口：密码生成器 → 密码派生。实现日期：2026-10-28。

## 使用与恢复

1. 通过原生安全输入设置短口令，可同时启用辅助主密码。
2. 设置用途、账户、轮换版本、长度、字符集合和组合策略。用途必须非空。
3. 如启用生物识别，先保存加密恢复包，并另外安全保存独立恢复密钥；确认后绑定设备。
4. 派生前后都可导出完整配置 JSON。配置中的随机盐无法从短口令推算，必须备份。页面不自动保存配置或秘密。
5. 再次使用或换设备时先导入原配置。启用生物识别的配置还须通过“从恢复包重新绑定”输入独立恢复密钥，再进行系统验证。
6. 输入相同的短口令和主密码，保持全部配置一致，即可复现同一组密码。增加批量数量保留原来的前缀。

配置和恢复包通过文本对话框导入/导出。输出与恢复密钥仅通过原生安全查看或受控复制读取；复制遵循项目授权流程，30 秒清理。

**安全边界：**短口令可被猜测；长输出、公开盐和叠加算法不增加短口令本身的熵。Argon2id 增加每次猜测成本，强主密码或独立随机因子增加必须获取的秘密材料。错误口令产生另一组密码，系统不存储用于判断口令正确性的快速校验值。

公开配置不是签名文件，导入时验证格式与资源边界，但不证明来源。请保留可信备份；任何有效参数被修改都会产生不同输出。恢复包对因子、版本域和配置盐做认证，不对公开用途等所有字段承诺真实性。用途/账户等元数据在备份中可见。

## 密码学协议

- 所有整数边界在 Rust 重新验证。未知字段/版本/算法拒绝执行。
- 配置 JSON 规范字段顺序：version,salt,purpose,account,revision,length,alphabet,requiredClasses,stages,useMaster,useBiometric,kdf。
- kdf 字段顺序：memoryKib,iterations,parallelism。序列化使用 Rust serde_json 的紧凑 UTF-8 表示；对象的输入顺序不影响输出。字符串不做 Unicode 归一化或去空格。
- 盐是随机 32 字节的无填充 base64url。短口令与主密码为严格 UTF-8；随机因子为随机 32 字节的无填充 base64url 文本（43 字节）。
- 域 D = UTF8("cipher-vault/password-derivation/v1") || 00。
- Argon2id 输入为 D || len(short):u32be || short || len(master):u32be || master || len(factor):u32be || factor；未启用因子的长度为零。启用却缺失因子直接失败。
- Argon2id v0x13 输出 32 字节根密钥。默认 m=65536 KiB、t=3、p=4；支持 64–256 MiB（1024 KiB 步长）、t=3–6、p=1–4，不按设备静默调参。
- 条目上下文 C = D || len(config):u32be || config || index:u32be，索引从零开始，不包含批量数量。
- HKDF 使用 SHA-256，extract salt 固定为 D。每个阶段由根密钥以 C || "/stage-key-nonce/" || position:u32be || algorithm:u32be 扩展 56 字节；密钥取前 32 字节（SM4 取 16），nonce 从第 32 字节开始取算法所需长度。
- 初始状态是 SHA-256(C)。首先执行强制 AES-256-GCM，再按顺序执行用户选择的完整组合。每阶段 AAD=C，加密上一阶段全部输出（包含标签）。
- 固定协议消息与完整上下文绑定：相同阶段密钥/nonce 只能重加密同一消息。接口不接受通用消息，禁止挪作通用确定性加密。
- 最终状态以 C || "/password-output/" 作为 HKDF info 扩展 32 字节流种子。
- HMAC-SHA256 流输入为 UTF8("cipher-vault/password-derivation/v1/stream") || 00 || counter:u32be，计数从 1 开始。
- 字符池按 Unicode scalar 顺序去重并排除字符后写入配置；Rust 要求配置中的字符唯一。字节拒绝采样消除取模偏差，完整候选拒绝采样满足必选字符类别，不使用“强制插入再洗牌”。
- 类别位：ASCII 小写=1、大写=2、数字=4、其余非控制字符=8。Unicode 字母不等同 ASCII 大小写类别。
- 边界：16–128 个输出字符，1–20 个条目，2–256 个池字符，1–7 个不重复组合阶段，候选最多4096次、单字符拒绝最多1024次。极端不平衡字符池可能达到上限，此时失败而不降低要求。

算法 ID 与现有模块一致：AES-256-GCM=0、XChaCha20-Poly1305=2、Camellia-GCM=3、Twofish-GCM=4、Serpent-GCM=5、Kuznyechik-GCM=6、SM4-GCM=7。强制 AES 层不可关闭。多层组合不等于各算法安全位数相加。

## 因子保护

恢复密钥由 CSPRNG 独立生成 256 位，不能改为用户选择的弱短密码。以恢复专用域和配置盐通过 HKDF 派生 AES-256-GCM 密钥，随机 96 位 nonce；恢复包认证错误、盐不匹配或密钥错误一律失败。丢失因子与恢复密钥后，仅凭指纹不能找回原来的输出。

| 平台 | 本地保护 | 限制 |
| --- | --- | --- |
| Android | Android Keystore AES-256-GCM、每操作强生物认证 CryptoObject、TEE/StrongBox 检查 | API 24+；生物注册变更使密钥失效；记录位于 noBackupFilesDir |
| iOS | 独立 Keychain 服务、biometryCurrentSet、WhenPasscodeSetThisDeviceOnly | 不同步；生物注册或设备保护变更可能失效 |
| Windows | 独立 Windows Hello KeyCredential；对专用上下文的 RSA-PKCS1-SHA256 签名，经 HKDF 派生本地 AES-GCM 包装密钥 | Hello 可使用 PIN；不宣称强制生物识别、TPM 证明或对同一用户所有程序的隔离 |
| 其他平台 | 不启用生物识别因子绑定 | 已要求因子的配置不会静默降级 |

Windows 签名必须是通过本次公钥验证的 256 字节确定性签名，签名材料不交给 Dart、不用作远程挑战。替换设备绑定先创建独立别名并写入新记录，再删除旧密钥；失败保留旧记录。公开注册表中的内容仅为已加密记录。

## 指纹密钥映射 v1

工具箱的「指纹密钥映射」复用上面的因子、配置和恢复包。仅接受 `useBiometric=true` 的配置。创建、恢复绑定由本机系统验证授权，每次派生重新解锁。恢复包与独立恢复密钥合在一起可以恢复因子，请分别保管。既有配置可通过同一份因子在密码派生与密钥映射之间使用。映射编号是公开盐的前十个字符，只用于辨认配置。

- 令 S 为配置盐解码后的 32 字节，F 为 32 字节随机因子的规范无填充 base64url 文本（43 字节）。两份文件都恰好 32 字节，无头部、换行或口令校验值。不同输出使用独立的域，原始密钥文件不包含 F。
- 原始密钥为 HKDF-SHA256，salt=S，IKM=F，info 为 ASCII `cipher-vault/fingerprint-mapping/v1/raw` 后接一个零字节。
- 口令派生密钥使用 Argon2id v0x13，盐 S，内存 65536 KiB，迭代 3 次，并行度 4。输入为 ASCII `cipher-vault/fingerprint-mapping/v1/combined`、一个零字节、定长 F 和基础口令的原始 UTF-8（1–16384 字节）依次拼接。口令区分大小写和空白，不做 Unicode 归一化。
- 指纹口令派生仍使用上文的密码派生 v1 协议，强制包含 F。用途、账户、轮换、主密码、KDF 和字符规则等密码选项只作用于密码输出。

### 移动端人脸验证与换机

进入页面时只查询设备能力。iOS 在检查生物认证策略后读取 [biometryType](https://developer.apple.com/documentation/localauthentication/lacontext/biometrytype)。Android 12 及以上可显示[系统提供的提示](https://developer.android.com/reference/android/hardware/biometrics/BiometricManager.Strings)，提示不用于判定认证是否成功。设备类型、验证方式和提示都不写入配置，也不参与密钥计算。

「验证当前映射」通过与导出相同的解锁接口读取指定配置的受保护因子，随后立即释放句柄。验证成功只说明本机能解锁该配置，不会缓存授权，也不证明基础口令正确。要核对跨设备输出，请比较同一配置下导出文件的摘要。

[iOS LocalAuthentication](https://developer.apple.com/documentation/localauthentication) 与 Keychain 的 `biometryCurrentSet` 允许使用系统登记的 Face ID 或 Touch ID。Android 通过 [BiometricPrompt](https://developer.android.com/identity/sign-in/biometric-auth) 和 Keystore 的逐次认证密钥，仅允许 [Class 3](https://source.android.com/docs/security/features/biometric) 生物识别并沿用硬件检查。可用于解锁屏幕的普通人脸识别不一定满足条件。系统选择可用方式，无法承诺仅限指纹、仅限人脸或两者同时验证。

系统不会交付[指纹图像或特征](https://source.android.com/docs/security/features/authentication/fingerprint-hal)供应用计算稳定密钥。应用不采集相机画面或人脸模板。要从指纹设备迁移到人脸设备，请在新设备恢复相同的 F 和 S 并重新绑定。独立创建映射得到的结果不同。新设备的系统验证无法证明两台设备的使用者为同一个人。

密码和因子只以原生句柄传递。用户确认文件导出后，Rust 将最终的 32 字节交给文件保存流程。保存完成、取消或丢弃迟到结果时清理应用持有的临时字节。系统文件选择器、文件提供方和导出的文件可能保留副本。

## 生命周期与内存

秘密输入、输出、根密钥、密码候选和 Argon2 工作区使用项目原生受保护内存；必要的库/平台临时缓冲区尽力清零。沿用项目内存锁定与显式会话授权规则，不宣称所有操作系统/密码库临时副本都可锁页或可证明擦除。

密码派生时 Dart 只持有不透明凭据对象和公开配置。Rust 后台任务拥有输入副本，原 isolate 轮询并一次性接收结果。密钥文件与密码派生共用单个任务名额。取消后不再交付结果，正在运行的 Argon2 在计算返回后清理。切后台、失焦（受控系统提示和文件选择器除外）、清除或页面销毁均取消任务并释放页面秘密。

## 复核与验证

tests.rs 包含固定跨实现向量、参数/因子限制、组合算法、域分离、前缀稳定、恢复篡改与原生任务生命周期测试；device.rs 验证 Windows 包装密钥/盐绑定。reference_vector.py 是独立 Python 参考计算器，仅用于测试公开固定夹具，不用于产品处理用户密码。

Flutter 测试目录：test/features/password_derivation/。通过本机编译/单元测试不等于真实生物识别硬件验收；仍需在设备上测试取消、锁屏、注册变更、重装/跨设备恢复、Windows Hello 提示与签名稳定性。iOS 需在 macOS/Xcode 构建并真机验证。本实现未经独立密码学安全审计。

参考规范：RFC 9106（Argon2）、RFC 5869（HKDF）、NIST SP 800-38D（GCM）。标准原语的安全性不自动等同于整个应用获得安全认证。
