import 'dart:typed_data';

/// Stable native identity captured when a writable container lease is opened.
final class VeraCryptContainerIdentity {
  const VeraCryptContainerIdentity({
    required this.volumeSerial,
    required this.fileIndex,
  });

  final String volumeSerial;
  final String fileIndex;

  @override
  bool operator ==(Object other) =>
      other is VeraCryptContainerIdentity &&
      volumeSerial == other.volumeSerial &&
      fileIndex == other.fileIndex;

  @override
  int get hashCode => Object.hash(volumeSerial, fileIndex);

  @override
  String toString() => 'VeraCryptContainerIdentity($volumeSerial:$fileIndex)';
}

/// Metadata sampled from the same stable native handle as container I/O.
final class VeraCryptContainerAccessState {
  const VeraCryptContainerAccessState({
    required this.identity,
    required this.length,
    required this.modifiedMicrosUtc,
  });

  final VeraCryptContainerIdentity identity;
  final int length;
  final int modifiedMicrosUtc;
}

final class VeraCryptContainerAccessCapabilities {
  const VeraCryptContainerAccessCapabilities({
    required this.supported,
    required this.platform,
    required this.maximumChunkBytes,
    required this.identityKind,
  });

  final bool supported;
  final String platform;
  final int maximumChunkBytes;
  final String identityKind;
}

final class VeraCryptContainerAccessException implements Exception {
  const VeraCryptContainerAccessException(this.code, this.message);

  final String code;
  final String message;

  @override
  String toString() => 'VeraCryptContainerAccessException($code): $message';
}

/// A fixed-length random-access view backed by one stable native file handle.
///
/// Implementations must not use or expose a shared file cursor. Writes beyond
/// the length captured at open time are rejected.
abstract interface class VeraCryptContainerAccessLease {
  String get absolutePath;

  VeraCryptContainerIdentity get identity;

  bool get isClosed;

  Future<int> length();

  Future<Uint8List> readAt(int offset, int length);

  Future<void> writeAt(int offset, Uint8List bytes);

  Future<void> flush();

  /// Samples identity, fixed length, and modification time from the lease.
  Future<VeraCryptContainerAccessState> captureState();

  /// Re-reads the identity from the leased native handle.
  Future<VeraCryptContainerIdentity> verifyIdentity();

  /// Releases the native handle. Repeated calls are safe.
  Future<void> close();
}
