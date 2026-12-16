import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerTestsPart1();
  _registerTestsPart2();
  _registerTestsPart3();
  _registerTestsPart4();
}

void _registerTestsPart1() {
  test('native platform security ABIs remain absent from Dart source', () {
    const forbidden = <String>[
      'cvt_secure_communication_device_key_host_abi_version',
      'cvt_secure_communication_device_key_host_register',
      'cvt_secure_communication_device_key_host_probe',
      'HostRegistrationV1',
      'HostRegistrationResultV1',
      'ProbeRequestV1',
      'ProbeResultV1',
      'cvt_secure_communication_checkpoint_host_register',
      'cvt_secure_communication_checkpoint_host_probe_exact',
      'cvt_secure_communication_checkpoint_operation_create',
      'cvt_secure_communication_checkpoint_operation_execute',
      'cvt_secure_communication_checkpoint_read_operation_create',
      'cvt_secure_communication_checkpoint_read_operation_execute',
      'HostRegistrationV1',
      'ReadOperationCreateRequestV1',
      'WriteOperationCreateRequestV1',
      'cvt_secure_communication_encrypted_store_probe',
      'cvt_secure_communication_pairing_host_begin',
      'cvt_secure_communication_pairing_host_confirm',
      'Java_app_vocabulary_cipher_1vault_1toolbox_'
          'SecureCommunicationEncryptedStoreNative_nativeProbe',
    ];
    final violations = <String>[];
    for (final entity in Directory('lib').listSync(recursive: true)) {
      if (entity is! File || !entity.path.endsWith('.dart')) {
        continue;
      }
      final source = entity.readAsStringSync();
      for (final token in forbidden) {
        if (source.contains(token)) {
          violations.add('${entity.path}: $token');
        }
      }
    }
    expect(
      violations,
      isEmpty,
      reason:
          'Platform key ids, callbacks, and capability handles must never '
          'enter the Dart FFI surface: $violations',
    );
  });
}

void _registerTestsPart2() {
  _registerDarwinDeviceKeyTest();
}

void _registerDarwinDeviceKeyTest() {
  test(
    'Darwin device-key support is device-only and runtime-probed',
    _darwinDeviceKeyTest,
  );
}

void _darwinDeviceKeyTest() {
  final store = _read(
    'darwin/secure_communication/SecureCommunicationDeviceKeyStore.swift',
  );
  final native = _read(
    'darwin/secure_communication/SecureCommunicationDeviceKeyNative.swift',
  );
  final bridge = _read(
    'darwin/secure_communication/'
    'SecureCommunicationDeviceKeyNativeBridge.c',
  );
  final checkpointStore = _read(
    'ios/Runner/PasswordVaultRollbackAnchorStore.swift',
  );
  final checkpointNative = _read(
    'darwin/secure_communication/'
    'SecureCommunicationCheckpointNative.swift',
  );
  final checkpointBridge = _read(
    'darwin/secure_communication/'
    'SecureCommunicationCheckpointNativeBridge.c',
  );
  final iosPlugin = _read(
    'ios/Runner/SecureCommunicationPlatformSecurityPlugin.swift',
  );
  final macosPlugin = _read(
    'macos/Runner/SecureCommunicationPlatformSecurityPlugin.swift',
  );

  _checkDarwinStore(store, native, bridge);
  _checkDarwinPlugins(iosPlugin, macosPlugin);
  _checkDarwinCheckpoint(checkpointStore, checkpointNative, checkpointBridge);
  _checkDarwinProjects();
}

void _checkDarwinStore(String store, String native, String bridge) {
  expect(store, contains('kSecAttrAccessibleWhenUnlockedThisDeviceOnly'));
  expect(store, contains('kSecAttrSynchronizable as String] = false'));
  expect(store, contains('kSecUseDataProtectionKeychain'));
  expect(store, contains('HMAC<SHA256>.authenticationCode'));
  expect(
    native,
    contains('cvt_secure_communication_darwin_device_key_register_and_probe'),
  );
  expect(native, contains('darwinDeviceKeyLoadOrCreate'));
  expect(native, contains('return status == 0 && protection == 1'));
  expect(bridge, contains('_Static_assert(sizeof(HostRegistrationV1) == 32'));
  expect(bridge, contains('kNativeInvalidHandle'));
}

void _checkDarwinPlugins(String iosPlugin, String macosPlugin) {
  for (final plugin in <String>[iosPlugin, macosPlugin]) {
    expect(
      plugin,
      contains('SecureCommunicationDarwinDeviceKeyNative.shared.probe()'),
    );
    expect(plugin, isNot(contains('"deviceKeyWrapping": supported()')));
    expect(plugin, contains('"encryptedRecordStore": unavailable('));
  }
  expect(
    iosPlugin,
    contains('SecureCommunicationDarwinCheckpointNative.shared.probe('),
  );
  expect(iosPlugin, isNot(contains('"exactRollbackCheckpoint": supported()')));
  expect(
    iosPlugin,
    contains('let responseApplicationActive = applicationActive'),
  );
  expect(
    iosPlugin,
    contains('let responseCaptureActive = UIScreen.main.isCaptured'),
  );
  expect(macosPlugin, contains('"exactRollbackCheckpoint": unavailable('));
}

void _checkDarwinCheckpoint(
  String checkpointStore,
  String checkpointNative,
  String checkpointBridge,
) {
  expect(
    checkpointStore,
    contains('kSecAttrAccessibleWhenUnlockedThisDeviceOnly'),
  );
  expect(checkpointStore, contains('kSecAttrSynchronizable as String: false'));
  expect(checkpointStore, contains('kSecUseDataProtectionKeychain'));
  expect(checkpointStore, contains('func readForNative('));
  expect(checkpointStore, contains('func compareAndWriteForNative('));
  expect(
    checkpointNative,
    contains('cvt_secure_communication_darwin_checkpoint_register_and_probe'),
  );
  expect(
    checkpointNative,
    contains('cvt_secure_communication_checkpoint_host_probe_exact'),
  );
  expect(
    checkpointBridge,
    contains('_Static_assert(sizeof(HostRegistrationV1) == 40'),
  );
  expect(checkpointBridge, contains('kNativeInvalidHandle'));
}

void _checkDarwinProjects() {
  final iosProject = _read('ios/Runner.xcodeproj/project.pbxproj');
  final macosProject = _read('macos/Runner.xcodeproj/project.pbxproj');
  for (final project in <String>[iosProject, macosProject]) {
    expect(
      project,
      contains('SecureCommunicationDeviceKeyStore.swift in Sources'),
    );
    expect(
      project,
      contains('SecureCommunicationDeviceKeyNative.swift in Sources'),
    );
    expect(
      project,
      contains('SecureCommunicationDeviceKeyNativeBridge.c in Sources'),
    );
  }
  expect(
    iosProject,
    contains('PasswordVaultRollbackAnchorStore.swift in Sources'),
  );
  expect(
    iosProject,
    contains('SecureCommunicationCheckpointNative.swift in Sources'),
  );
  expect(
    iosProject,
    contains('SecureCommunicationCheckpointNativeBridge.c in Sources'),
  );
}

void _registerTestsPart3() {
  _registerAndroidWindowsProbeTest();
}

void _registerAndroidWindowsProbeTest() {
  test(
    'Android and Windows claims remain tied to native probes',
    _androidWindowsProbeTest,
  );
}

void _androidWindowsProbeTest() {
  final androidPlugin = _read(
    'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/'
    'SecureCommunicationPlatformSecurityPlugin.kt',
  );
  final androidStore = _read(
    'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/'
    'SecureCommunicationAndroidDeviceKeyStore.kt',
  );
  final androidCheckpointStore = _read(
    'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/'
    'PasswordVaultRollbackAnchorPlugin.kt',
  );
  final androidCheckpointNative = _read(
    'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/'
    'SecureCommunicationCheckpointNative.kt',
  );
  final androidEncryptedStore = _read(
    'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/'
    'SecureCommunicationEncryptedStoreNative.kt',
  );
  final proguard = _read('android/app/proguard-rules.pro');
  final windowsProbe = _read(
    'windows/runner/secure_communication_platform_security_channel.cpp',
  );
  final windowsStore = _read(
    'windows/runner/secure_communication_storage_probe.cpp',
  );
  _checkAndroidPlugins(
    androidPlugin,
    androidStore,
    androidCheckpointStore,
    androidCheckpointNative,
    androidEncryptedStore,
  );
  _checkAndroidProguard(proguard);
  _checkWindowsProbes(windowsProbe, windowsStore);
}

void _checkAndroidPlugins(
  String plugin,
  String store,
  String checkpointStore,
  String checkpointNative,
  String encryptedStore,
) {
  expect(plugin, contains('SecureCommunicationDeviceKeyNative.probe'));
  expect(
    plugin,
    contains('SecureCommunicationCheckpointNative.probe(rollbackAnchorStore)'),
  );
  expect(
    plugin,
    contains(
      'SecureCommunicationEncryptedStoreNative.probeStatus(activity.applicationContext)',
    ),
  );
  expect(plugin, isNot(contains('KEY_ENCRYPTED_RECORD_STORE to supported()')));
  expect(store, contains('isStrongDeviceBinding'));
  expect(store, contains('RESULT_HARDWARE_BOUND'));
  expect(checkpointStore, contains('fun readForNative('));
  expect(checkpointStore, contains('fun compareAndWriteForNative('));
  expect(checkpointStore, contains('synchronized(OPERATION_LOCK)'));
  expect(checkpointNative, contains('nativeRegisterAndProbe(store)'));
  expect(encryptedStore, contains('context.noBackupFilesDir'));
  expect(encryptedStore, contains('context.isDeviceProtectedStorage'));
  expect(encryptedStore, contains('users?.isUserUnlocked == true'));
  expect(encryptedStore, contains('Os.lstat('));
  expect(encryptedStore, contains('status.st_uid == Process.myUid()'));
  expect(encryptedStore, contains('OsConstants.S_ISDIR(status.st_mode)'));
  expect(encryptedStore, contains('OsConstants.S_ISREG(status.st_mode)'));
  expect(encryptedStore, contains('nativeProbe(database.absolutePath)'));
}

void _checkAndroidProguard(String proguard) {
  for (final className in <String>[
    'SecureCommunicationAndroidDeviceKeyStore',
    'PasswordVaultRollbackAnchorPlugin',
    'SecureCommunicationCheckpointNative',
    'SecureCommunicationDeviceKeyNative',
    'SecureCommunicationEncryptedStoreNative',
  ]) {
    expect(
      proguard,
      contains(
        '-keep class app.vocabulary.cipher_vault_toolbox.$className { *; }',
      ),
    );
  }
}

void _checkWindowsProbes(String probe, String store) {
  expect(probe, contains('ProbeSecureCommunicationStorage()'));
  expect(store, contains('keys.Initialize('));
  expect(store, contains('keys.ProbeRuntime()'));
  expect(probe, isNot(contains('"deviceKeyWrapping"] = Supported')));
}

void _registerTestsPart4() {
  test('Linux remains fail-closed before any platform channel call', () {
    final platformPort = _read(
      'lib/src/features/secure_communication/infrastructure/platform/'
      'secure_communication_platform_security.dart',
    );
    expect(
      platformPort,
      contains('_platform == SecureCommunicationPlatform.linux ||'),
    );
    expect(
      platformPort.indexOf('_platform == SecureCommunicationPlatform.linux'),
      lessThan(platformPort.indexOf("invokeMethod<Object?>('probe'")),
    );
    final rustModules = _read('rust/src/secure_communication/mod.rs');
    final encryptedStoreModule = rustModules.indexOf(
      'pub(crate) mod encrypted_store_runtime_probe;',
    );
    expect(encryptedStoreModule, greaterThanOrEqualTo(0));
    expect(
      rustModules.substring(0, encryptedStoreModule),
      endsWith(
        '#[cfg(all(\n'
        '    feature = "secure-communication-durable-provider",\n'
        '    not(target_os = "linux")\n'
        '))]\n',
      ),
    );
  });

  test('durable product keys are derived inside the Rust native boundary', () {
    final durableAdapter = _read(
      'rust/src/secure_communication/durable_checkpoint_store.rs',
    );
    final processProbe = _read(
      'verification/secure_communication_windows_process_probe/src/main.rs',
    );

    expect(durableAdapter, contains('load_registered('));
    expect(durableAdapter, contains('PURPOSE_STORAGE_ROOT'));
    expect(durableAdapter, contains('Hkdf::<Sha256>::new'));
    expect(
      durableAdapter,
      contains('cvt.secure-comm/sqlcipher-database-key/v1'),
    );
    expect(
      durableAdapter,
      contains('cvt.secure-comm/provider-anchor-auth-key/v1'),
    );
    expect(
      durableAdapter,
      contains('cvt.secure-comm/checkpoint-storage-key/v1'),
    );
    expect(durableAdapter, isNot(contains('database_key: &[u8; 32]')));
    expect(durableAdapter, isNot(contains('anchor_key: [u8; 32]')));
    expect(durableAdapter, isNot(contains('storage_key: [u8;')));
    expect(processProbe, isNot(contains('const DATABASE_KEY')));
    expect(processProbe, isNot(contains('const ANCHOR_KEY')));
    expect(processProbe, contains('product_modes_reject_caller_key_material'));
  });
}

String _read(String path) => File(path).readAsStringSync();
