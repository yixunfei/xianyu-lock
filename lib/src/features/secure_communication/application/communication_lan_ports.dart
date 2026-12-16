import 'dart:typed_data';

typedef CommunicationLanProgress = void Function(int bytesTransferred);

final class CommunicationLanStatus {
  const CommunicationLanStatus({
    required this.queued,
    required this.remaining,
    required this.discovering,
    required this.matchingPeers,
  });
  final int queued;
  final Duration remaining;
  final bool discovering;
  final int matchingPeers;
}

abstract interface class CommunicationLanEndpoint {
  String get connectionCode;
  CommunicationLanStatus status({String? peerCode});
  Future<void> discover();
  Future<void> sendExact(Uint8List ciphertext, String peerCode);
  Uint8List? take();
  void close();
}

abstract interface class CommunicationLanEndpointLifecycleProvider {
  Future<void> sendExactWithProgress(
    Uint8List ciphertext,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  });

  Future<void> cancelSend(String peerCode, {required String operationId});
}

/// Endpoints without stream-level lifecycle support are closed on abort.
extension CommunicationLanEndpointLifecycle on CommunicationLanEndpoint {
  Future<void> sendExactWithProgress(
    Uint8List ciphertext,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) async {
    if (this is CommunicationLanEndpointLifecycleProvider) {
      await (this as CommunicationLanEndpointLifecycleProvider)
          .sendExactWithProgress(
            ciphertext,
            peerCode,
            operationId: operationId,
            idleTimeout: idleTimeout,
            totalTimeout: totalTimeout,
            onProgress: onProgress,
          );
      return;
    }
    await sendExact(ciphertext, peerCode);
    onProgress(ciphertext.length);
  }

  Future<void> cancelSend(
    String peerCode, {
    required String operationId,
  }) async {
    if (this is CommunicationLanEndpointLifecycleProvider) {
      await (this as CommunicationLanEndpointLifecycleProvider).cancelSend(
        peerCode,
        operationId: operationId,
      );
    } else {
      close();
    }
  }
}

typedef CommunicationLanFactory = Future<CommunicationLanEndpoint> Function(
  String address,
);

enum CommunicationLanFailureReason { unsupportedPlatform, addressTooLong }

final class CommunicationLanException implements Exception {
  const CommunicationLanException(this.code, {this.reason});
  final int code;
  final CommunicationLanFailureReason? reason;
  @override
  String toString() => reason == null
      ? 'LAN operation failed ($code).'
      : 'LAN operation failed ($code: $reason).';
}

final class CommunicationLanSendException implements Exception {
  const CommunicationLanSendException(this.code);
  final int code;

  String get reason => switch (code) {
    1 => 'invalid_input',
    2 => 'expired',
    4 => 'connection_failed',
    5 => 'peer_rejected',
    7 => 'endpoint_closed',
    8 => 'busy',
    _ => 'unavailable',
  };

  @override
  String toString() => 'LAN send failed ($reason).';
}
