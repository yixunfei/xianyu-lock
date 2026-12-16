import '../../../../services/crypto_native/crypto_native.dart';
import 'veracrypt_contracts.dart';

/// Borrowed credentials; never serialized or written into the outer FAT.
final class VeraCryptHiddenProtection {
  const VeraCryptHiddenProtection({
    required this.credential,
    this.pim = 0,
    this.keyFile,
  });

  final CryptoNativeCredentialHandle? credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
}

/// Authenticated absolute byte interval, retained only for this session.
final class VeraCryptProtectedRange {
  const VeraCryptProtectedRange(this.start, this.length);

  final int start;
  final int length;

  bool intersects(int offset, int count) =>
      count > 0 && offset < start + length && start < offset + count;
}

final class VeraCryptHiddenProtectionException implements Exception {
  const VeraCryptHiddenProtectionException(this.reason);
  final String reason;

  @override
  String toString() => 'VeraCryptHiddenProtectionException($reason)';
}
