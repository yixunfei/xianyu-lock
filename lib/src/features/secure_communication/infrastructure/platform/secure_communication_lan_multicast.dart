import 'dart:async';

import 'package:flutter/services.dart';

import '../../application/communication_lan_ports.dart';

/// Android Wi-Fi discovery owns a bounded foreground multicast lease. The
/// native host also drops every lease on pause or after its maximum lifetime.
final class CommunicationLanMulticastLease {
  CommunicationLanMulticastLease._(this._channel, this._token);
  static const channelName =
      'app.vocabulary.cipher_vault_toolbox/secure_communication_lan';
  final MethodChannel _channel;
  final int _token;
  bool _released = false;

  static Future<CommunicationLanMulticastLease> acquire({
    MethodChannel channel = const MethodChannel(channelName),
  }) async {
    var abandoned = false;
    final pending = channel
        .invokeMethod<Object?>('acquireMulticast', const {'protocolVersion': 1})
        .then((value) {
          if (value is! Map ||
              value['protocolVersion'] != 1 ||
              value['lease'] is! int ||
              (value['lease'] as int) <= 0) {
            throw const CommunicationLanException(12);
          }
          final lease = CommunicationLanMulticastLease._(
            channel,
            value['lease'] as int,
          );
          if (abandoned) unawaited(lease.release());
          return lease;
        });
    try {
      return await pending.timeout(const Duration(seconds: 3));
    } on Object {
      throw const CommunicationLanException(12);
    } finally {
      abandoned = true;
    }
  }

  Future<void> release() async {
    if (_released) return;
    _released = true;
    try {
      await _channel
          .invokeMethod<void>('releaseMulticast', {
            'protocolVersion': 1,
            'lease': _token,
          })
          .timeout(const Duration(seconds: 3));
    } on Object {
      // The native foreground/expiry owner remains responsible for release.
    }
  }
}
