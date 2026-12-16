import 'dart:async';

import '../features/secure_communication/application/transport_ports.dart';

enum SecureCommunicationChannelPhase {
  idle,
  checking,
  sending,
  receiving,
  verifying,
  accepted,
  cancelled,
  failed,
  indeterminate,
}

/// One foreground operation owns cancellation even before a dispatch ID exists.
final class SecureCommunicationChannelTask {
  bool cancelled = false;
  bool committed = false;
  Future<void> Function()? abort;
  Future<void>? _cancellation;

  void check(bool current) {
    if (cancelled || !current) {
      if (committed) throw const SecureTransportIndeterminateException();
      throw const SecureTransportCancelledException();
    }
  }

  Future<void> cancel() {
    cancelled = true;
    return _cancellation ??= _abort();
  }

  Future<void> _abort() async {
    try {
      await abort?.call().timeout(const Duration(milliseconds: 250));
    } on Object {
      throw const SecureTransportIndeterminateException();
    }
  }
}
