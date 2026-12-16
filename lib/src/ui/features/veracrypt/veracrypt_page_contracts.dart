import 'veracrypt_page_dependencies.dart';

enum VeraCryptCreateSizeUnit { mib, gib }

typedef VeraCryptOpenPickerForTesting = Future<List<PlatformFile>?> Function({
  required String purpose,
  required bool allowMultiple,
});

typedef VeraCryptCreateWorkerForTesting =
    Future<ToolboxVeraCryptCreateContainerResult> Function(
      ToolboxVeraCryptCipherChain cipherChain,
    );

typedef VeraCryptOpenSessionWorkerForTesting =
    Future<ToolboxVeraCryptSessionOpenResult> Function({
      required File file,
      required CryptoNativeCredentialHandle? credential,
      required int pim,
      required ToolboxVeraCryptKeyFileInspectionResult? keyFile,
      required ToolboxVeraCryptUnlockOptions unlockOptions,
      required ToolboxVeraCryptCancellationToken cancellationToken,
    });

final class VeraCryptUiCredential {
  const VeraCryptUiCredential({required this.credential, required this.pim});

  final CryptoNativeCredentialHandle? credential;
  final int pim;

  void dispose() => credential?.dispose();
}

final class VeraCryptCreateDestination {
  const VeraCryptCreateDestination({required this.fileName, this.localPath});

  final String fileName;

  /// An operation-local desktop path. Mobile/Web provider destinations keep
  /// this null because their save APIs require the completed output bytes.
  final String? localPath;

  bool get usesDeferredProvider => localPath == null;
}
