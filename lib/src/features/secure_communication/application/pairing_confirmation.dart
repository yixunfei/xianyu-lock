import 'dart:typed_data';

import '../domain/secure_communication_limits.dart';

/// The explicit output of a trusted confirmation ceremony. The invitation
/// inspection adapter must never manufacture this confirmation automatically.
final class SecureCommunicationPairingConfirmation {
  // Public callback names match the platform adapter; ownership stays private.
  // ignore: prefer_initializing_formals
  SecureCommunicationPairingConfirmation({
    required this.identityGeneration,
    required Uint8List confirmedPeerRoot,
    required Uint8List confirmedInvitationDigest,
    this.nativeConfirmationHandle = 0,
    this.releaseNative,
  }) : _root = Uint8List.fromList(confirmedPeerRoot),
       _digest = Uint8List.fromList(confirmedInvitationDigest) {
    SecureCommunicationLimits.requireUint64(
      identityGeneration,
      'identityGeneration',
    );
    if (identityGeneration == 0 ||
        _root.length != 32 ||
        _digest.length != 32 ||
        _root.every((v) => v == 0) ||
        _digest.every((v) => v == 0)) {
      throw ArgumentError('Pairing confirmation is incomplete.');
    }
  }

  final int identityGeneration;
  final int nativeConfirmationHandle;
  final void Function(int)? releaseNative;
  bool _disposed = false;
  bool get isDisposed => _disposed;
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    if (nativeConfirmationHandle != 0) {
      releaseNative?.call(nativeConfirmationHandle);
    }
  }

  final Uint8List _root;
  final Uint8List _digest;
  Uint8List get confirmedPeerRoot => Uint8List.fromList(_root);
  Uint8List get confirmedInvitationDigest => Uint8List.fromList(_digest);
}
