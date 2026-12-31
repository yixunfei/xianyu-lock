import 'dart:async';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:flutter/services.dart';
import 'package:flutter/foundation.dart' show listEquals;

import '../../domain/transport_capability_models.dart';
import '../../domain/secure_communication_limits.dart';
import 'secure_ble_transport.dart';
import 'secure_ble_receipt.dart';

/// Typed MethodChannel boundary for a platform BLE implementation. The
/// native side owns Bluetooth permissions, GATT objects and all peer bytes;
/// Dart receives only bounded capability metadata and exact opaque frames.
final class MethodChannelSecureBlePlatformAdapter
    implements SecureBleBidirectionalPlatformAdapter {
  MethodChannelSecureBlePlatformAdapter({
    MethodChannel? channel,
    required this.peerAddress,
    this.probeTimeout = const Duration(seconds: 5),
  }) : _channel = channel ?? const MethodChannel(channelName) {
    if (!_isSafePeerAddress(peerAddress)) {
      throw ArgumentError.value(peerAddress, 'peerAddress');
    }
    if (probeTimeout <= Duration.zero ||
        probeTimeout > const Duration(minutes: 1)) {
      throw ArgumentError.value(probeTimeout, 'probeTimeout');
    }
  }

  static const String channelName =
      'app.vocabulary.cipher_vault_toolbox/secure_communication_ble';
  static const int protocolVersion = 1;

  final MethodChannel _channel;
  final String peerAddress;
  final Duration probeTimeout;
  final Map<String, Completer<void>> _cancellations = {};

  Future<void> requestPermission({required bool receive}) async {
    if (!Platform.isAndroid) return;
    final granted = await _channel
        .invokeMethod<bool>('requestPermission', receive ? 'receive' : 'send')
        .timeout(const Duration(seconds: 60));
    if (granted != true) {
      throw PlatformException(code: 'bluetooth_permission_missing');
    }
  }

  @override
  Future<SecureTransportCapability> probeCapability() async {
    try {
      final raw = await _channel
          .invokeMethod<Object?>('probe', <String, Object?>{
            'protocolVersion': protocolVersion,
            'peerAddress': peerAddress,
          })
          .timeout(probeTimeout);
      return _decodeCapability(raw);
    } on MissingPluginException {
      return _unavailable('ble_plugin_unavailable');
    } on PlatformException catch (error) {
      return _unavailable(_safeReason(error.code, 'ble_probe_failed'));
    } on Object {
      return _unavailable('ble_probe_failed');
    }
  }

  @override
  Future<void> sendFrames({
    required String operationId,
    required List<Uint8List> frames,
    required Duration timeout,
    required void Function(int bytesTransferred) onProgress,
  }) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId) ||
        frames.isEmpty ||
        frames.length > 1024) {
      throw ArgumentError('Invalid BLE send identity or frame count.');
    }
    if (timeout <= Duration.zero || timeout > SecureBleLimits.maximumTask) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    if (_cancellations.isNotEmpty) {
      throw StateError('BLE platform send is busy.');
    }
    final copied = <Uint8List>[];
    for (final frame in frames) {
      if (frame.length <= 34 || frame.length > SecureBleLimits.maxFrameBytes) {
        throw ArgumentError.value(frame.length, 'frame.length');
      }
      copied.add(Uint8List.fromList(frame));
    }
    final expectedReceipt = secureBleReceiptForFrames(copied);
    var active = true;
    var polling = false;
    final pollFailure = Completer<void>();
    final cancelled = Completer<void>();
    _cancellations[operationId] = cancelled;
    final send = _channel.invokeMethod<Object?>('sendFrames', <String, Object?>{
      'protocolVersion': protocolVersion,
      'operationId': operationId,
      'peerAddress': peerAddress,
      'frames': copied,
      'timeoutMillis': timeout.inMilliseconds,
    });
    final poll = Timer.periodic(const Duration(milliseconds: 200), (_) async {
      if (!active || polling) return;
      polling = true;
      try {
        final raw = await _channel
            .invokeMethod<Object?>('sendProgress', {
              'protocolVersion': protocolVersion,
              'operationId': operationId,
            })
            .timeout(probeTimeout);
        if (active) onProgress(_decodeProgress(raw, operationId));
      } on Object catch (error, stack) {
        if (active && !pollFailure.isCompleted) {
          pollFailure.completeError(error, stack);
        }
      } finally {
        polling = false;
      }
    });
    try {
      final result = await Future.any<Object?>([
        send,
        pollFailure.future,
        cancelled.future.then<void>(
          (_) => throw PlatformException(code: 'ble_cancelled'),
        ),
      ]).timeout(timeout);
      if (result is! Map<Object?, Object?> ||
          result.length != 2 ||
          result['operationId'] != operationId ||
          result['receipt'] is! Uint8List ||
          !listEquals(result['receipt'] as Uint8List, expectedReceipt)) {
        throw StateError('BLE receipt does not confirm the exact capsule.');
      }
      onProgress(copied.fold<int>(0, (sum, frame) => sum + frame.length - 34));
    } finally {
      active = false;
      poll.cancel();
      _cancellations.remove(operationId);
      for (final frame in copied) {
        wipeSensitiveListBestEffort(frame);
      }
    }
  }

  int _decodeProgress(Object? raw, String operationId) {
    if (raw is! Map<Object?, Object?> ||
        raw.length != 2 ||
        raw['operationId'] != operationId ||
        raw['bytesTransferred'] is! int) {
      throw StateError('BLE progress is not bound to the active operation.');
    }
    final bytes = raw['bytesTransferred'] as int;
    if (bytes < 0 || bytes > SecureCommunicationLimits.maxCapsuleBytes) {
      throw StateError('BLE progress is out of bounds.');
    }
    return bytes;
  }

  @override
  Future<List<Uint8List>> receiveFrames({required Duration timeout}) async {
    if (timeout <= Duration.zero || timeout > SecureBleLimits.maximumTask) {
      throw ArgumentError.value(timeout, 'timeout');
    }
    await requestPermission(receive: true);
    // Reserve part of the caller's budget for native cleanup and delivery.
    final millis = timeout.inMilliseconds;
    final reserve = (millis ~/ 5).clamp(0, 500);
    final raw = await _channel
        .invokeMethod<Object?>('receiveFrames', <String, Object?>{
          'protocolVersion': protocolVersion,
          'timeoutMillis': millis - reserve,
        })
        .timeout(timeout);
    if (raw is! List<Object?> || raw.length > 1024) {
      throw StateError('BLE receive response is malformed.');
    }
    final frames = <Uint8List>[];
    for (final value in raw) {
      if (value is! Uint8List ||
          value.length <= 34 ||
          value.length > SecureBleLimits.maxFrameBytes) {
        throw StateError('BLE receive frame is malformed.');
      }
      frames.add(Uint8List.fromList(value));
    }
    return List<Uint8List>.unmodifiable(frames);
  }

  @override
  Future<void> cancel(String operationId) async {
    if (!SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError.value(operationId, 'operationId');
    }
    final signal = _cancellations[operationId];
    if (signal != null && !signal.isCompleted) signal.complete();
    try {
      await _channel
          .invokeMethod<void>('cancel', <String, Object?>{
            'protocolVersion': protocolVersion,
            'operationId': operationId,
          })
          .timeout(const Duration(milliseconds: 250));
    } on MissingPluginException {
      throw PlatformException(code: 'ble_cancellation_unavailable');
    }
  }

  SecureTransportCapability _decodeCapability(Object? raw) {
    if (raw is! Map<Object?, Object?> || raw.length != 4) {
      return _unavailable('ble_malformed_probe');
    }
    final version = raw['protocolVersion'];
    final state = raw['state'];
    final reason = raw['reasonCode'];
    final maxBytes = raw['maxBytes'];
    if (version != protocolVersion ||
        state is! String ||
        reason is! String ||
        maxBytes is! int ||
        reason.isEmpty ||
        reason.length > SecureTransportCapability.maxReasonCodeCharacters ||
        maxBytes < 0) {
      return _unavailable('ble_malformed_probe');
    }
    final parsedState = switch (state) {
      'supported' => SecureCapabilityState.supported,
      'degraded' => SecureCapabilityState.degraded,
      'unavailable' => SecureCapabilityState.unavailable,
      'unverified' => SecureCapabilityState.unverified,
      _ => null,
    };
    if (parsedState == null) return _unavailable('ble_malformed_probe');
    return SecureTransportCapability(
      kind: SecureTransportKind.ble,
      state: parsedState,
      reasonCode: reason,
      maxBytes: maxBytes,
    );
  }

  SecureTransportCapability _unavailable(String reason) =>
      SecureTransportCapability(
        kind: SecureTransportKind.ble,
        state: SecureCapabilityState.unavailable,
        reasonCode: _safeReason(reason, 'ble_unavailable'),
        maxBytes: 0,
      );

  static String _safeReason(String value, String fallback) {
    if (value.isEmpty ||
        value.length > 64 ||
        value.contains(RegExp(r'[^a-z0-9_-]'))) {
      return fallback;
    }
    return value;
  }

  static bool _isSafePeerAddress(String value) =>
      value.length <= 64 && RegExp(r'^[0-9A-Fa-f:-]+$').hasMatch(value);
}
