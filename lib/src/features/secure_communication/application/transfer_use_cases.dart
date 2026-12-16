import 'dart:typed_data';

import '../domain/conversation_models.dart';
import '../domain/transport_capability_models.dart';
import 'secure_artifact_models.dart';
import 'transport_ports.dart';

enum SecureArtifactKind {
  encryptedFile,
  vaultTransfer,
  steganographyCarrier,
  publicKey,
  contentMedia,
  veraCryptContainer,
  identityRecovery,
}

abstract interface class SecureArtifactSource {
  SecureArtifactKind get kind;

  int get declaredBytes;

  String get mediaType;

  Object get nativeSourceHandle;

  void dispose();
}

abstract interface class SecureArtifactSourcePort {
  Future<SecureArtifactSource> acquire();
}

abstract interface class CovertCarrierPort {
  Future<Object> embed({
    required OpaqueDeliveryCapsule capsule,
    required P2pStegoLocatorHandle locatorHandle,
    required Object carrierSource,
  });

  Future<OpaqueDeliveryCapsule> reveal({
    required Object carrierSource,
    required P2pStegoLocatorHandle locatorHandle,
    required int maximumAttempts,
    required Duration timeout,
  });

  Future<bool> verifyWrittenCarrier(Object carrierSource);
}

abstract interface class PublicBlobTransportPort {
  /// Uploads the actual verified embed result. The port derives its byte
  /// length and source handle; callers cannot substitute an unrelated source.
  Future<Uri> upload({
    required Object carrier,
    required bool currentOperationConfirmed,
  });

  Future<Object> download({
    required Uri uri,
    required int maximumBytes,
    required Duration timeout,
  });
}

/// One explicit public-carrier attempt owns one provider session. Cancellation
/// signals its I/O; the caller must also await the pipeline and [close].
abstract interface class SecurePublicBlobSession
    implements PublicBlobTransportPort {
  void cancel();
  Future<void> close();
}

final class SecureArtifactTransferRequest {
  const SecureArtifactTransferRequest({
    required this.source,
    required this.conversationId,
    required this.transport,
    required this.publicUploadConfirmed,
  });

  final SecureArtifactSource source;
  final ConversationId conversationId;
  final SecureTransportKind transport;
  final bool publicUploadConfirmed;
}

final class ValidateArtifactTransferUseCase {
  const ValidateArtifactTransferUseCase();

  void call(SecureArtifactTransferRequest request) {
    if (request.source.declaredBytes < 0 ||
        request.source.declaredBytes > 1024 * 1024 * 1024) {
      throw ArgumentError('Artifact size is outside the admitted range.');
    }
    if (request.transport == SecureTransportKind.publicCarrier &&
        !request.publicUploadConfirmed) {
      throw StateError(
        'Public carrier upload requires current-operation confirmation.',
      );
    }
    if (request.source.kind == SecureArtifactKind.identityRecovery &&
        request.transport == SecureTransportKind.automatic) {
      throw StateError(
        'Identity recovery artifacts require an explicit route.',
      );
    }
  }
}

Uint8List copyShareableBytes(Uint8List source) => Uint8List.fromList(source);
