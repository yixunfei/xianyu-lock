import 'dart:typed_data';

import 'communication_lan_ports.dart' show CommunicationLanProgress;
import 'durable_pairing_ports.dart';

enum CommunicationDirectAddressMode { configured, stun, candidates }

final class CommunicationDirectConfiguration {
  CommunicationDirectConfiguration({
    required this.admission,
    required Uint8List generation,
    required this.listen,
    required this.address,
    required this.mode,
    List<String> stunServers = const [],
  }) : generation = Uint8List.fromList(generation).asUnmodifiableView(),
       stunServers = List.unmodifiable(stunServers) {
    if (generation.length != 16 ||
        generation.every((v) => v == 0) ||
        listen.isEmpty ||
        listen.length > 128 ||
        address.length > 128 ||
        (address.isEmpty &&
            mode != CommunicationDirectAddressMode.candidates) ||
        (mode != CommunicationDirectAddressMode.candidates &&
            stunServers.isNotEmpty) ||
        (address.isEmpty && stunServers.isEmpty) ||
        stunServers.length > 2 ||
        stunServers.toSet().length != stunServers.length ||
        stunServers.any((value) => value.isEmpty || value.length > 128)) {
      throw ArgumentError('Invalid direct endpoint configuration.');
    }
  }
  final SecureCommunicationDurableAdmissionHandle admission;
  final Uint8List generation;
  final String listen;
  final String address;
  final CommunicationDirectAddressMode mode;
  final List<String> stunServers;

  String? get advertisedAddress =>
      mode == CommunicationDirectAddressMode.stun || address.isEmpty
      ? null
      : address;
  List<String> get explicitStunServers =>
      mode == CommunicationDirectAddressMode.stun ? [address] : stunServers;
}

final class CommunicationDirectStatus {
  const CommunicationDirectStatus({
    required this.queued,
    required this.remaining,
  });
  final int queued;
  final Duration remaining;
}

abstract interface class CommunicationDirectEndpoint {
  String get connectionCode;
  Future<CommunicationDirectStatus> status();

  /// Native-verified common digest of this session and both leaf identities.
  /// Local admission digests are directional and cannot correlate two peers.
  Future<Uint8List> rendezvousBinding();

  /// Checks signed route, recipient and current native MLS session binding.
  Future<void> verifyPeer(String peerCode);

  /// Certificate-pinned TLS handshake only. Does not enqueue an MLS message.
  Future<void> probePeer(String peerCode);
  Future<void> sendExactWithProgress(
    Uint8List bytes,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  });
  Future<void> cancelSend(String peerCode, {required String operationId});
  Future<Uint8List?> take();
  void close();
}

typedef CommunicationDirectFactory =
    Future<CommunicationDirectEndpoint> Function(
      CommunicationDirectConfiguration configuration,
    );
