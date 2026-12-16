import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_transport.dart';

final class ControlledLanEndpoint
    implements
        CommunicationLanEndpoint,
        CommunicationLanEndpointLifecycleProvider {
  final sends = <Completer<void>>[];
  final progress = <void Function(int)>[];
  final payloads = <Uint8List>[];
  int cancellations = 0;
  Future<void> Function()? abort;
  bool immediate = false;

  @override
  String get connectionCode => 'test-offer';
  @override
  CommunicationLanStatus status({String? peerCode}) =>
      const CommunicationLanStatus(
        queued: 0,
        remaining: Duration(seconds: 120),
        discovering: false,
        matchingPeers: 0,
      );
  @override
  Future<void> discover() async {}
  @override
  void close() {}
  @override
  Uint8List? take() => null;
  @override
  Future<void> sendExact(Uint8List ciphertext, String peerCode) =>
      throw StateError('The progress-aware endpoint must be called.');
  @override
  Future<void> sendExactWithProgress(
    Uint8List ciphertext,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) {
    payloads.add(ciphertext);
    progress.add(onProgress);
    final pending = Completer<void>();
    sends.add(pending);
    if (immediate) pending.complete();
    return pending.future;
  }

  @override
  Future<void> cancelSend(
    String peerCode, {
    required String operationId,
  }) async {
    cancellations++;
    await abort?.call();
  }
}

final class ControlledBleBackend implements SecureBlePlatformAdapter {
  Completer<SecureTransportCapability>? probe;
  final started = Completer<String>();
  final sent = Completer<void>();
  final cancellations = <String>[];
  void Function(int)? progress;

  static const available = SecureTransportCapability(
    kind: SecureTransportKind.ble,
    state: SecureCapabilityState.supported,
    reasonCode: 'host_oracle',
    maxBytes: 1024,
  );

  @override
  Future<SecureTransportCapability> probeCapability() async =>
      probe == null ? available : await probe!.future;
  @override
  Future<void> sendFrames({
    required String operationId,
    required List<Uint8List> frames,
    required Duration timeout,
    required void Function(int) onProgress,
  }) {
    progress = onProgress;
    started.complete(operationId);
    return sent.future;
  }

  @override
  Future<void> cancel(String operationId) async =>
      cancellations.add(operationId);
}
