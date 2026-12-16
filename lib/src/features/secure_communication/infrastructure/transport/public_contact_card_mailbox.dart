import 'dart:typed_data';

import '../../application/public_contact_card_ingress.dart';
import '../../application/public_card_invitation_reception.dart';
import 'secure_transport_mailbox.dart';

/// One native card route, one bounded GET. The durable ingress owns reserve
/// and burn ordering; this adapter cannot create or attest that authority.
final class PublicContactCardMailbox implements PublicCardInvitationConnection {
  PublicContactCardMailbox._(this._capability, this._adapter, this.timeout);

  static Future<PublicContactCardMailbox> connect({
    required Uri endpoint,
    required PublicContactCardIngressEntry entry,
    required int bucketBytes,
    required List<Uint8List> trustAnchorsPem,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    if (bucketBytes > 256 * 1024 ||
        timeout <= Duration.zero ||
        timeout > const Duration(seconds: 30)) {
      throw ArgumentError(
        'Public card object exceeds its bounded ingress contract.',
      );
    }
    final capability = BlindMailboxCapability(
      endpoint: endpoint,
      routeTag: entry.routeTag,
      bucketBytes: bucketBytes,
    );
    final verifier = BlindMailboxDeploymentVerifier.pinned(
      trustAnchorsPem: trustAnchorsPem,
    );
    try {
      final adapter = await verifier.verifyAndCreateAdapter(
        capability: capability,
        timeout: timeout,
      );
      return PublicContactCardMailbox._(capability, adapter, timeout);
    } finally {
      verifier.close();
    }
  }

  final BlindMailboxCapability _capability;
  final BlindMailboxHttpAdapter _adapter;
  final Duration timeout;
  bool _readStarted = false;
  bool _closed = false;

  @override
  Future<Uint8List?> read({
    required Uint8List routeTag,
    required int maximumBytes,
  }) async {
    _validateRoute(routeTag);
    if (_readStarted ||
        maximumBytes < _capability.bucketBytes ||
        maximumBytes > 256 * 1024) {
      throw StateError(
        'The public entry read is already consumed or exceeds its limit.',
      );
    }
    _readStarted = true;
    final result = await _adapter.take(
      mailboxCapability: _capability,
      maximumBytes: maximumBytes,
      timeout: timeout,
    );
    return result?.bytes;
  }

  @override
  Future<void> delete({required Uint8List routeTag}) async {
    _validateRoute(routeTag);
    if (!_readStarted) throw StateError('An unread entry cannot be deleted.');
    await _adapter.deleteBestEffort(timeout: timeout);
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _adapter.close();
  }

  void _validateRoute(Uint8List route) {
    final bound = _capability.routeTag;
    if (_closed || route.length != bound.length) {
      throw StateError('Invalid public card route.');
    }
    for (var i = 0; i < route.length; i++) {
      if (route[i] != bound[i]) {
        throw StateError('Public card route substitution rejected.');
      }
    }
  }
}
