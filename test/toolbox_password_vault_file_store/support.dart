import 'dependencies.dart';

final class PasswordVaultFileStoreTestContext {
  late Directory directory;
  late File file;
  late ToolboxPasswordVaultFileStore store;

  Future<void> setUp() async {
    directory = await Directory.systemTemp.createTemp('cvt_vault_store_');
    file = File('${directory.path}${Platform.pathSeparator}vault.vspvault');
    store = createPureDartPasswordVaultFileStore(maxBytes: 1024);
  }

  Future<void> tearDown() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  }
}

Uint8List passwordVaultFileStoreTestValidBytes(int revision) {
  return Uint8List.fromList(<int>[0x43, 0x56, 0x54, revision]);
}

Uint8List passwordVaultFileStoreTestLargeValidBytes(int length, int revision) {
  final bytes = Uint8List(length);
  bytes[0] = 0x43;
  bytes[1] = 0x56;
  bytes[2] = 0x54;
  bytes[3] = revision;
  bytes[length - 1] = revision ^ 0xff;
  return bytes;
}

void passwordVaultFileStoreTestValidateVault(Uint8List bytes) {
  if (bytes.length != 4 ||
      bytes[0] != 0x43 ||
      bytes[1] != 0x56 ||
      bytes[2] != 0x54) {
    throw const FormatException('invalid test vault');
  }
}

void passwordVaultFileStoreTestValidateLargeVault(Uint8List bytes) {
  if (bytes.length < 4 ||
      bytes[0] != 0x43 ||
      bytes[1] != 0x56 ||
      bytes[2] != 0x54) {
    throw const FormatException('invalid test vault');
  }
}
