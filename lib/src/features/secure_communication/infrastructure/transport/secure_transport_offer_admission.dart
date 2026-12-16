import 'dart:typed_data';

import '../../domain/secure_communication_limits.dart';
import '../../domain/transport_capability_models.dart';
import 'secure_transport_framing.dart';

enum SecureTransportOfferRejection {
  expired,
  lifetimeExceeded,
  unsupportedKind,
  replayedNonce,
  unknownEndpoint,
  replayProtectionUnavailable,
}

final class SecureTransportOfferException implements Exception {
  const SecureTransportOfferException(this.reason);

  final SecureTransportOfferRejection reason;

  @override
  String toString() => 'Secure transport offer rejected: ${reason.name}.';
}

final class SecureTransportOfferPolicy {
  SecureTransportOfferPolicy({
    required int currentSlot,
    int maximumLifetimeSlots = 24 * 60,
    Set<SecureTransportKind> allowedKinds = const <SecureTransportKind>{
      SecureTransportKind.direct,
      SecureTransportKind.lan,
      SecureTransportKind.ble,
      SecureTransportKind.relay,
      SecureTransportKind.mailbox,
      SecureTransportKind.publicCarrier,
    },
  }) : currentSlot = currentSlot,
       maximumLifetimeSlots = maximumLifetimeSlots,
       allowedKinds = Set<SecureTransportKind>.unmodifiable(allowedKinds) {
    if (!SecureCommunicationLimits.isValidUint64(currentSlot) ||
        maximumLifetimeSlots <= 0 ||
        maximumLifetimeSlots > SecureCommunicationLimits.maxUint64 ||
        allowedKinds.isEmpty ||
        allowedKinds.contains(SecureTransportKind.automatic)) {
      throw ArgumentError('Transport offer policy is invalid.');
    }
  }

  final int currentSlot;
  final int maximumLifetimeSlots;
  final Set<SecureTransportKind> allowedKinds;

  void validate(SecureTransportOfferV1 offer) {
    if (!allowedKinds.contains(offer.kind)) {
      throw const SecureTransportOfferException(
        SecureTransportOfferRejection.unsupportedKind,
      );
    }
    if (offer.expiresSlot <= currentSlot) {
      throw const SecureTransportOfferException(
        SecureTransportOfferRejection.expired,
      );
    }
    if (offer.expiresSlot - currentSlot > maximumLifetimeSlots) {
      throw const SecureTransportOfferException(
        SecureTransportOfferRejection.lifetimeExceeded,
      );
    }
  }
}

/// Closed boundary for the unfinished configured offer resolver.
/// Admission requires an atomic durable nonce store across process restarts.
/// An in-memory cache cannot provide that guarantee, even with an expiry limit.
final class ConfiguredTransportOfferRegistry<TEndpoint> {
  ConfiguredTransportOfferRegistry(
    Iterable<ConfiguredTransportEndpoint<TEndpoint>> endpoints, {
    this.maximumRememberedNonces = 1024,
  }) {
    if (maximumRememberedNonces <= 0 || maximumRememberedNonces > 4096) {
      throw ArgumentError.value(
        maximumRememberedNonces,
        'maximumRememberedNonces',
      );
    }
  }

  final int maximumRememberedNonces;

  int get rememberedNonceCount => 0;

  TEndpoint resolve(
    SecureTransportOfferV1 offer, {
    required SecureTransportOfferPolicy policy,
  }) {
    throw const SecureTransportOfferException(
      SecureTransportOfferRejection.replayProtectionUnavailable,
    );
  }
}

final class ConfiguredTransportEndpoint<TEndpoint> {
  ConfiguredTransportEndpoint({
    required this.kind,
    required Uint8List token,
    required this.endpoint,
  }) : _token = Uint8List.fromList(token) {
    if (kind == SecureTransportKind.automatic ||
        _token.isEmpty ||
        _token.every((byte) => byte == 0) ||
        _token.length > SecureTransportFrameLimits.maxEndpointBytes) {
      throw ArgumentError('Configured transport endpoint is invalid.');
    }
  }

  final SecureTransportKind kind;
  final Uint8List _token;
  final TEndpoint endpoint;

  Uint8List get token => Uint8List.fromList(_token);
}
