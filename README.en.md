# Xianyu Lock · 咸鱼锁

[中文](README.md) · **English** · [User guide](USER_GUIDE.en.md) · [Build and run](#build-and-run) · [Security reporting](SECURITY.md)

<img align="right" src="logo.png" width="104" alt="Xianyu Lock icon">

Xianyu Lock brings file encryption, a password vault, key management and secure messaging into one local-first toolbox. You can encrypt a document, manage account credentials and check a backup before moving to a new device. Text and file encryption, vaults and hashing work offline. Online communication and public file sharing contact the services you choose.

Development continues here from [Cipher Vault Toolbox](https://github.com/yixunfei/cipher-vault-toolbox). This repository contains the Flutter app, Rust core, native bridges and optional self-hosted services. Start with the [build instructions](#build-and-run) to run this source. Packages from the old repository belong to the previous project.

> [!IMPORTANT]
> **Keep your old installation and backups.** Project formats start at V1, without automatic migration from earlier releases. Validate a copy using the original version before switching. Package IDs can overlap. Use compatible versions on both ends of a conversation and a fresh data directory for self-hosted services. [Moving devices](USER_GUIDE.en.md#moving-to-a-new-device)

## Start with a practice file

Some platforms prevent screenshots, recording or window sharing. A black capture can be expected. Use disposable data to follow this example with capture protection enabled.

1. **Find the tool.** Use Home search or Ctrl+K or ⌘K on desktop. Open file encryption and choose a small text file such as `demo.txt`.
2. **Save ciphertext.** Leave the defaults in place, confirm a disposable passphrase and save under a new name. Wait for confirmation and keep the original.
3. **Open it again.** Return to Home, choose file decryption and select the saved ciphertext. Enter the same passphrase and save the result separately.
4. **Verify recovery.** Compare the byte lengths and full SHA-256 digests of the original and restored files. If using cloud storage, download and check again on the receiving device.

| Goal | Open | Check before you finish |
| --- | --- | --- |
| Share a message | [Text and files](USER_GUIDE.en.md#text-and-file-encryption) | Save the complete output. A long preview can be truncated |
| Manage logins | [Vault](USER_GUIDE.en.md#password-vault) | Lock, reopen and read the entry. CSV and TSV exports contain plaintext |
| Use device verification | [Key mapping](USER_GUIDE.en.md#fingerprint-key-mapping) | Separate recovery materials. Anyone holding an exported 32-byte key file can use it |
| Sign or encrypt for a recipient | [Keys and signatures](USER_GUIDE.en.md#keys-signatures-and-recipients) | Verify the fingerprint and the key purpose |
| Send a carrier | [Steganography](USER_GUIDE.en.md#steganography-and-media) | Extract from the received file after transfer. Transcoding can damage it |
| Exchange messages | [Communication](USER_GUIDE.en.md#secure-communication) | Compare safety codes. Distinguish channel acceptance, delivery and read status |
| Use OTP, Shamir or containers | [Other tools](USER_GUIDE.en.md#other-tools) | Keep recovery material. FAT exports above 64 MiB contain only the first 64 MiB |

See the [full guide](USER_GUIDE.en.md) for input settings, moving devices and troubleshooting.

## Features and current scope

| Feature | Available implementation | Boundaries |
| --- | --- | --- |
| Text encryption | Authenticated encryption, algorithm/cascade configuration, native credentials and key handles. `CVTENC01` text format | Algorithms and input methods depend on native platform capabilities |
| File encryption | Chunked `CVFILE01`, authenticated manifests, transactional output, system file selection | Large operations need enough output space. Inspect file state before retrying after a failure |
| Password vault | **Password Vault v1**: create/unlock, record management, native secret fields, CSV/TSV import, encrypted transfer, primary/shadow views | Sensitive actions require native input and protection. Shadow views provide no guarantee against coercion |
| Deterministic password derivation | Argon2id → HKDF → mandatory AES-256-GCM, followed by existing ordered cascades. Optional master password and system-protected random factor, profile backup and independently keyed recovery | Preserve the profile. Long output does not add entropy to a weak phrase. Android/iOS/Windows factor adapters still require real-device acceptance. [protocol and recovery guide](rust/src/password_derivation/README.md) |
| Fingerprint key mapping | Export an original key after system verification, or add a passphrase to derive a separate key file or password | Each file is an unencrypted 32-byte key. Moving to a new device requires the original recovery package and separate recovery key. |
| Keys and asymmetric tools | ML-DSA-65 signing and verification, ECC and SM2 signatures and recipient encryption | Protect exported private keys separately |
| Secret and identity helpers | Password/passphrase generation, key files, Shamir splitting/recovery, OTP/authenticator | The current screen uses standard V1. Extended V1 import is partially integrated. This release omits the scanner and does not request camera access |
| Integrity tools | Hash, HMAC, file digests, streaming large-file verification | A hash is not keyed authentication. HMAC requires the same key on both sides |
| Media steganography | Image, WAV, and JPEG carriers, capacity checks, encoding/decoding, failure handling | JPEG recompression can destroy data. Robust MP4 remains partially integrated on Android |
| Text steganography | Experimental IRSC-Rewrite with Chinese and English rewrite carriers | No undetectability guarantee. Resource versions must match and carrier text must remain intact |
| Text steganography: high-capacity subfeature | Invisible Unicode / visible Base64url, shared encryption before hiding, extraction and decryption, existing ciphertext transport. Up to 1 MiB of plaintext | Easy to detect. Character filtering may destroy data. Large plaintext uses ordinary Flutter memory |
| Content media and image helpers | PNG/WAV content encoding/decoding, image capacity/canvas expansion | Single-file HTML generation is available only in the service layer. The app shows limits for each supported format and carrier. |
| Public space | Upload/download workflows for services including Uguu and Filebin | Uses third-party networks. Size limits, retention, and availability depend on the service |
| VeraCrypt tools | Container inspection/unlock, FAT12/16/32 browsing/export, stable-handle container management on Windows | Does not provide universal OS mounting. The new cross-platform VFS is incomplete |
| Secure communication | OpenMLS sessions, pairing and safety codes, durable state, outbox/inbox recovery. LAN, file, mailbox, relay, and public contact-card implementations | Enabled through local protection, channel configuration, and admission checks. Real-device and deployment acceptance remains necessary |

Cryptographic operations are concentrated in Rust. Flutter handles the interface, workflow coordination, and platform interactions. Keep application defaults for routine operations. Advanced algorithm combinations should serve a specific requirement.

## Platforms

| Platform | Current role | Development requirements |
| --- | --- | --- |
| Windows | Main desktop development and native-protection integration platform | Flutter, Visual Studio Desktop development with C++, Windows SDK, CMake, Rust |
| Android | Native secure input, file access, and communication integration. Emulator debug builds | Android SDK/NDK, Java, appropriate Rust targets, device/emulator. Some behavior requires a physical device |
| iOS / macOS | Flutter projects and Apple native bridges are included | macOS, Xcode, relevant signing setup. Verify each feature separately |
| Linux | Desktop project is included | Flutter Linux toolchain. Native protection and some communication capabilities remain limited |
| Web | Not enabled | Requires local files, `dart:io`, and platform-native capabilities |

An included platform project or successful compilation does not certify every security feature. Sensitive entry points can be disabled when required protection is unavailable.

## Implementation overview

- **Application**: Flutter/Dart implements responsive screens, routing, settings, localization, and business state. Feature modules increasingly follow `domain / application / infrastructure` boundaries, with UI and platform services in their respective layers.
- **Cryptography and memory**: Rust implements cryptographic operations, format parsing, sensitive memory, and credential handles. Native resources have explicit lifecycle and disposal paths to reduce secret copies on the Dart heap.
- **Files and persistence**: authenticated formats, bounded processing, and transactional commits. Vaults, communication storage, and file output have separate abstractions rather than embedding storage logic in screens.
- **Communication**: OpenMLS provides the session protocol, with SQLCipher-related durable storage. Coordination handles pairing, send/receive, recovery, and channel admission.
- **Platforms**: Android, Windows, and Apple bridges supply secure input, protected display, file sources, and lifecycle events. Sensitive operations fail closed when required capabilities are unavailable.
- **Services**: optional Python standard-library services coordinate peers and transport opaque ciphertext. A TLS reverse proxy provides the public edge and upstream certificate pinning. Services do not hold client message-decryption keys.

`hook/build.dart` and `native_toolchain_rust` integrate Rust builds. The Dart package remains `cipher_vault_toolbox`, and native namespaces retain their current identifiers. These are independent of the GitHub repository name.

## Repository structure

```text
.
├── lib/
│   ├── main.dart                     # Application entry
│   ├── l10n/catalog/                 # Seven-language CSV and maintenance metadata
│   └── src/
│       ├── app/                      # Composition, routing, settings
│       ├── core/                     # Encoding, sensitive buffers, shared contracts
│       ├── features/                 # Business domains and implementations
│       ├── services/                 # FFI, storage, secure input, platform adapters
│       ├── i18n/                     # Localization loading and lookup
│       └── ui/                       # Screens, feature UI, shared components
├── rust/                             # Cryptographic core, communication, resources
├── verification/                     # Build dependencies and runtime test support
├── android/ ios/ windows/ macos/ linux/  # Platform projects
├── darwin/                           # Shared Apple-native implementation
├── services/                         # Optional coordination/ciphertext services and deployment
├── hook/                             # Flutter native-build hook
├── scripts/                          # Build, test, architecture, release checks
├── test/ integration_test/ test_driver/ # Unit, widget, device tests
├── tool/                             # Development benchmark tools
├── pubspec.yaml / pubspec.lock       # Dart dependencies and lockfile
└── README.md / README.en.md
```

Some retained `verification/` components still carry probe names but are referenced by production Rust dependencies or runtime tests. Do not remove them based on naming alone. Historical planning, review artifacts, build output, and local deployment data are excluded from the versioned source tree.

## Build and run

### Environment

The current development baseline is **Flutter 3.47.9 / Dart 3.13.7**. `pubspec.yaml` requires Dart `^3.13.7`. `rust/rust-toolchain.toml` pins **Rust 1.91.0**. Install the compiler and required platform targets with rustup. Keep dependency lockfiles with the source.

| Target | Additional requirements |
| --- | --- |
| Windows desktop | Visual Studio Desktop development with C++, Windows SDK, CMake, and Perl for native Rust/OpenSSL builds |
| Android | Android SDK/NDK, compatible Java, device/emulator, Rust Android target |
| Android builds on Windows | Unix shell from Git for Windows/MSYS2. The build hook discovers the shell, while explicit `PERL` configuration takes precedence |
| Apple platforms | macOS, Xcode, corresponding SDK, signing, and dependencies required by Flutter |
| Services and development checks | Python 3.13+, Node.js. Docker is optional for containerized service deployment |

Perl needs `Locale::Maketext::Simple`, `ExtUtils::MakeMaker`, and `Pod::Usage`. Initial native compilation downloads dependencies and takes substantially longer than incremental builds.

### Resolve dependencies and launch

Clone once. For an existing checkout, start at `flutter doctor -v` in the repository root.

```powershell
git clone https://github.com/yixunfei/xianyu-lock.git
cd xianyu-lock
flutter doctor -v
flutter pub get --enforce-lockfile
flutter devices
flutter run -d windows
# Or explicitly select an Android device
# flutter run -d <device-id>
```

Windows also has a unified script entry point:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cvt.ps1 doctor
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cvt.ps1 run -Device windows
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/cvt.ps1 build -Target windows
```

`run_app.ps1` defaults to Windows and remains attached to the debugging session. Use `r` to hot reload, `R` to hot restart, `d` to detach while leaving the app running, and `q` to quit. Changing secure-input modes requires a full application restart. Hot reload is insufficient.

### Android test packages and publisher builds

Use the dedicated local-testing script. Its default is a per-ABI profile package for local testing:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build_android_test_apk.ps1
# To debug with the regular application ID, choose one command for the device.
flutter build apk --debug --target-platform android-arm64 --no-pub
flutter build apk --debug --target-platform android-x64 --no-pub
```

Check the device with `adb shell getprop ro.product.cpu.abilist`. Choose `arm64-v8a` (`android-arm64`) for ARM64 phones or `x86_64` (`android-x64`) for x86_64 emulators. Both debug commands write to `app-debug.apk`. To cover both architectures in one debug APK, specify `--target-platform android-arm64,android-x64`. The APK assembly step checks the packaged ABIs and required native libraries.

Publisher entry points are `scripts/release_windows.ps1`, `release_android_apk.ps1`, `release_android_appbundle.ps1`, `release_linux.ps1`, `release_macos.ps1`, and `release_ios.ps1`. Inspect their parameter sections or PowerShell `Get-Help` for required arguments.

Android release signing reads local `android/key.properties` or the `CVT_ANDROID_KEYSTORE`, `CVT_ANDROID_KEYSTORE_PASSWORD`, `CVT_ANDROID_KEY_ALIAS`, and `CVT_ANDROID_KEY_PASSWORD` environment variables. Publisher packaging also requires relevant validation, signing materials, and an SBOM. A test build is not publisher-release acceptance. Do not commit signing files, credentials, artifacts, or symbols.

## Tests and checks

### Checking recovery and delivery

- Before retiring the old device, restore the mapping on another device with the original profile, recovery package and separately stored recovery key. Check the raw mapping output. If you used the combined mapping, check that output with the original passphrase as well. Close and unlock the imported vault again and read the original entries.
- For a full backup, export all entries and read the saved file back to verify both its length and contents. Keep the original if the export is partial, readback is unavailable or synchronization is pending. For cloud storage, verify the copy on the receiving device too.
- A local send record and a channel acceptance receipt describe separate steps. Delivery and read status each require the corresponding acknowledgement from the peer.

The [transfer test](integration_test/recovery_transfer_test.dart) uses synthetic data and two independent directories by default. It checks native import, reopening, record access and both mapping outputs. Two x86_64 Android emulators verified the V1 transfer from API 37 to API 36. After removing the transfer copy, the receiving device could read the original record and reproduce both mapping outputs. Biometric authorization needs a separate hardware test.

Prefer bounded batches scoped to the change. Before validating release inventories, install the pinned tools in an isolated Python environment with `python -m pip install --require-hashes --only-binary=:all: -r scripts/release-tools.txt`.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run_test_suite.ps1 -Suite fast -Concurrency 2 -TimeoutSeconds 1800 -IdleTimeoutSeconds 300
# Other suites: slow / security / full
flutter analyze --no-pub
dart scripts/check_architecture.dart
node scripts/audit_i18n_placeholders.js
node scripts/maintain_i18n_catalog.js --limit 20
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/audit_release_security.ps1
```

`scripts/test_all.ps1` runs tool self-checks, lockfile verification, formatting, architecture, analysis, Flutter tests, localization, and release-security checks. Native, communication, and real-device checks have dedicated scripts. Pure Dart tests do not replace platform security acceptance.

Service tests run independently:

```powershell
python -m unittest discover -s services/secure_ciphertext_service/tests -v
python -m unittest discover -s services/secure_rendezvous/tests -v
python -m unittest discover -s services/deploy -p "test_*.py" -v
```

Loopback TLS tests automatically generate [local fixtures](test/secure_communication/fixtures/README.md). Keep these separate from deployment credentials. The [interoperability guide](verification/post_quantum_probe/README.md) covers ML-DSA-65 message signatures with Go and the application.

## Optional self-hosted communication services

Local cryptographic tools do not require a server. For online coordination, mailboxes, relays, or public contact cards, use `services/secure_rendezvous`, `services/secure_ciphertext_service`, and `services/deploy`. They use the Python 3.13+ standard library and SQLite, without an external database service.

The following is a local development deployment. The certificate generator produces self-signed certificates. A public deployment requires suitable domains, trust configuration, and certificate lifecycle management:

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

The proxy defaults to loopback. Explicitly configure `PROXY_HOST` and certificates for external access. Keep upstream host ports 9443/8443 bound to loopback and expose only the proxy's 443 edge. The backend subnet is `172.31.244.0/29`. Update both composition and trusted proxy addresses if it overlaps existing networks.

The proxy trusts controlled socket sources rather than client forwarding headers. Health checks prove TLS/dispatch liveness only. Validate actual flows with smoke checks and two clients. Use `backup_store.py` and `restore_store.py`, starting with `--help`. Restores retire old capabilities and some routing state, which must be reprovisioned as instructed. Certificates, service data, route authorization, and backups belong in ignored local locations.

## Security boundaries

- Local-first means local crypto workflows can operate offline. Public-space and online communication features contact selected services. Users decide what to transmit.
- Android uses `FLAG_SECURE`. Windows uses window-capture exclusion and related platform mechanisms. These do not guarantee protection against administrators/root, a compromised OS, injection, or an external camera.
- Native sensitive memory, handles, and locking reduce exposure. They do not promise that secrets never enter memory or that erasure is absolute. Protect clipboard contents and plaintext import/export files separately.
- Steganographic undetectability, public-network deployment reliability, and consistent cross-platform security require independent validation. Experimental features should not be the only means of recovering data.

The app no longer offers RSA in its asymmetric tools. The ML-DSA-65 implementation and signing formats still need independent review.

## License and provenance

The project retains the [MIT license](LICENSE) and the original attribution to yixunfei. The [Rust core](rust/LICENSE) and crates marked Apache-2.0 keep their Apache-2.0 license. Third-party components keep their respective terms. See the [OpenMLS-derived code](rust/secure_comm_core/src/secure_communication/openmls_provider/memory_storage/LICENSE-MIT), [dependency notes](rust/third_party/README.md) and [SQLCipher notices](rust/third_party/sqlcipher-notices.txt).
