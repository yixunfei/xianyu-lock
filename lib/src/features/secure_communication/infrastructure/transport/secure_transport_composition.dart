// ignore_for_file: prefer_initializing_formals

import 'dart:async';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../../application/communication_lan_ports.dart';
import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_transport_registry.dart';
import 'secure_transport_send_operation.dart';
import 'secure_transport_mailbox.dart';
import 'secure_relay_transport.dart';

export 'secure_atomic_file_target.dart';
export 'secure_file_transport.dart';
export 'secure_public_carrier_transport.dart';
export 'secure_relay_transport.dart';
export 'secure_direct_socket_transport.dart';

/// A transport adapter bound to one already admitted LAN endpoint and peer
/// offer. The endpoint owns the network socket; this class owns only the
/// operation receipt and progress lifecycle.
final class SecureLanTransportAdapter
    implements SecureTransportAdapter, SecureTransportOperationIdProvider {
  SecureLanTransportAdapter({
    required CommunicationLanEndpoint endpoint,
    required String peerCode,
  }) : _endpoint = endpoint,
       _peerCode = peerCode {
    if (peerCode.isEmpty || peerCode.length > 4096) {
      throw ArgumentError.value(peerCode, 'peerCode');
    }
  }

  final CommunicationLanEndpoint _endpoint;
  final String _peerCode;
  final _slot = SecureTransportOperationSlot(SecureTransportKind.lan);

  @override
  SecureTransportKind get kind => SecureTransportKind.lan;

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) =>
      _slot.reserve(capsule);

  @override
  Future<SecureTransportCapability> capability() async {
    try {
      if (_slot.unavailable || _endpoint.status().remaining <= Duration.zero) {
        throw StateError('LAN endpoint requires reopening.');
      }
      return SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.supported,
        reasonCode: 'lan_endpoint_admitted',
        maxBytes: SecureCommunicationLimits.maxCapsuleBytes,
      );
    } on Object {
      return SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.unavailable,
        reasonCode: 'lan_endpoint_unavailable',
        maxBytes: 0,
      );
    }
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    if (selection.kind != kind &&
        selection.kind != SecureTransportKind.automatic) {
      throw StateError('LAN adapter received a different transport choice.');
    }
    SecureTransportSendOperation.validateTimeouts(totalTimeout, idleTimeout);
    final operationId = _slot.reserve(capsule);
    final operation = _slot.begin(
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      abort: () => _endpoint.cancelSend(_peerCode, operationId: operationId),
    );
    try {
      return await operation.run(
        (progress) => _endpoint.sendExactWithProgress(
          capsule.bytes,
          _peerCode,
          operationId: operationId,
          idleTimeout: idleTimeout,
          totalTimeout: totalTimeout,
          onProgress: progress,
        ),
      );
    } finally {
      _slot.release(operation);
    }
  }

  @override
  Future<void> cancel(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
    final active = _slot.active;
    if (active?.operationId == operationId) await active!.cancel();
    _slot.cancelReservation(operationId);
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      _slot.active?.operationId == operationId
      ? _slot.active!.progress
      : const Stream<SecureTransportProgress>.empty();
}

/// Default product assembly. Concrete adapters are supplied only after their
/// platform admission has been established. Every omitted channel remains
/// visible in the capability snapshot and fails closed at dispatch time.
final class SecureCommunicationTransportComposition {
  const SecureCommunicationTransportComposition._();

  static SecureTransportRegistry create({
    SecureTransportAdapter? direct,
    SecureTransportAdapter? lan,
    SecureTransportAdapter? ble,
    SecureTransportAdapter? relay,
    SecureTransportAdapter? mailbox,
    SecureTransportAdapter? publicCarrier,
    SecureTransportAdapter? airGap,
  }) => SecureTransportRegistry(<SecureTransportAdapter>[
    direct ??
        const UnavailableSecureTransportAdapter(
          kind: SecureTransportKind.direct,
          reasonCode: 'direct_backend_not_selected',
        ),
    lan ??
        const UnavailableSecureTransportAdapter(
          kind: SecureTransportKind.lan,
          reasonCode: 'lan_endpoint_not_selected',
        ),
    ble ??
        const UnavailableSecureTransportAdapter(
          kind: SecureTransportKind.ble,
          reasonCode: 'ble_backend_not_selected',
        ),
    relay ??
        const UnavailableSecureTransportAdapter(
          kind: SecureTransportKind.relay,
          reasonCode: 'relay_backend_not_selected',
        ),
    mailbox ??
        const UnavailableSecureTransportAdapter(
          kind: SecureTransportKind.mailbox,
          reasonCode: 'mailbox_deployment_not_verified',
        ),
    publicCarrier ??
        const UnavailableSecureTransportAdapter(
          kind: SecureTransportKind.publicCarrier,
          reasonCode: 'public_carrier_not_selected',
        ),
    airGap ??
        const UnavailableSecureTransportAdapter(
          kind: SecureTransportKind.airGap,
          reasonCode: 'file_target_not_selected',
        ),
  ]);

  static Future<SecureTransportRegistry> createWithVerifiedRelay({
    required SecureRelayCapability capability,
    required http.Client client,
    SecureTransportAdapter? direct,
    SecureTransportAdapter? lan,
    SecureTransportAdapter? ble,
    SecureTransportAdapter? mailbox,
    SecureTransportAdapter? publicCarrier,
    SecureTransportAdapter? airGap,
  }) async => create(
    direct: direct,
    lan: lan,
    ble: ble,
    relay: SecureRelayHttpAdapter.verified(
      capability: capability,
      client: client,
    ),
    mailbox: mailbox,
    publicCarrier: publicCarrier,
    airGap: airGap,
  );

  /// automatic route selection. The verifier is intentionally single-use;
  /// closing it after transfer is safe because ownership moves to the adapter.
  static Future<SecureTransportRegistry> createWithVerifiedMailbox({
    required BlindMailboxCapability capability,
    required List<Uint8List> trustAnchorsPem,
    Duration connectionTimeout = const Duration(seconds: 10),
    Duration verificationTimeout = const Duration(seconds: 10),
    Duration evidenceLifetime = const Duration(minutes: 5),
    SecureTransportAdapter? lan,
    SecureTransportAdapter? ble,
    SecureTransportAdapter? relay,
    SecureTransportAdapter? publicCarrier,
    SecureTransportAdapter? airGap,
  }) async {
    final verifier = BlindMailboxDeploymentVerifier.pinned(
      trustAnchorsPem: trustAnchorsPem,
      connectionTimeout: connectionTimeout,
    );
    try {
      final mailbox = await verifier.verifyAndCreateAdapter(
        capability: capability,
        timeout: verificationTimeout,
        evidenceLifetime: evidenceLifetime,
      );
      return create(
        lan: lan,
        ble: ble,
        relay: relay,
        mailbox: mailbox,
        publicCarrier: publicCarrier,
        airGap: airGap,
      );
    } finally {
      verifier.close();
    }
  }
}
