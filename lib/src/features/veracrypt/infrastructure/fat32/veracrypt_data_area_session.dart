import 'dart:typed_data';

import 'veracrypt_fat32_types.dart';

/// Narrow data-area capability required by the FAT reader/writer.
///
/// Keeping the FAT layer on this port prevents it from depending on the
/// unlocked-session implementation or the public VeraCrypt facade. The
/// concrete session remains responsible for header crypto and lifecycle.
abstract interface class VeraCryptDataAreaSession {
  bool get hasByteSource;
  int get encryptedAreaLength;
  bool get isClosed;
  bool get isWritable;

  /// Rejects access after close unless the caller belongs to an operation
  /// scope that was admitted before close began.
  void veracryptEnsureLifecycleAccess();

  /// Keeps session resources alive for one complete multi-step operation.
  Future<T> veracryptRunLifecycleScope<T>(Future<T> Function() action);

  Future<Uint8List> readDataAreaBytes({
    required int offsetInDataArea,
    required int length,
  });

  Uint8List readDataAreaBytesSync({
    required int offsetInDataArea,
    required int length,
  });

  Future<ToolboxVeraCryptDataWriteResult> writeDataAreaBytes({
    required int offsetInDataArea,
    required Uint8List bytes,
  });

  Future<void> veracryptVerifyBackingLength();
}
