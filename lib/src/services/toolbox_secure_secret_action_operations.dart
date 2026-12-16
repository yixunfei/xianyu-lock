import 'dart:async';

import 'package:flutter/services.dart';

import 'crypto_native/crypto_native.dart';
import 'secure_secret/secure_secret_models.dart';
import 'secure_secret/secure_secret_protocol_codec.dart';
import 'secure_input/high_risk_session_policy.dart';
import 'secure_input/secure_input_session.dart';
import 'secure_input/sensitive_exit_authorization.dart';
import 'toolbox_secure_secret_base.dart';

mixin ActionOperations on ToolboxSecureSecretDelegateBase {
  Future<ToolboxSecureSecretActionResult> revealCredential(
    CryptoNativeCredentialHandle credential,
    ToolboxSecureSecretReveal reveal,
  ) => _revealCredential(credential, reveal, 'revealCredential');

  /// Communication requires a separately admitted native surface. A platform
  /// without this entry point must reject it, including when ordinary reveal
  /// is available.
  Future<ToolboxSecureSecretActionResult> revealCommunicationMessage(
    CryptoNativeCredentialHandle credential,
    ToolboxSecureSecretReveal reveal,
  ) => _revealCredential(credential, reveal, 'revealCommunicationMessage');
  Future<ToolboxSecureSecretActionResult> _revealCredential(
    CryptoNativeCredentialHandle credential,
    ToolboxSecureSecretReveal reveal,
    String method,
  ) async {
    validateReveal(reveal);
    if (!HighRiskSessionPolicy.canUseSensitiveSurface) {
      return const ToolboxSecureSecretActionResult(
        status: ToolboxSecureSecretActionStatus.unavailable,
      );
    }
    final effectiveReveal = ToolboxSecureSecretReveal(
      title: reveal.title,
      dismissLabel: reveal.dismissLabel,
      maximumDuration: HighRiskSessionPolicy.revealTtl(reveal.maximumDuration),
    );
    final lease = credential.duplicate();
    try {
      final result = await runNativePrompt<ToolboxSecureSecretActionResult>(
        purpose: 'credential-reveal',
        busyResult: () => const ToolboxSecureSecretActionResult(
          status: ToolboxSecureSecretActionStatus.busy,
        ),
        unavailableResult: () => const ToolboxSecureSecretActionResult(
          status: ToolboxSecureSecretActionStatus.unavailable,
        ),
        cancelledResult: () => const ToolboxSecureSecretActionResult(
          status: ToolboxSecureSecretActionStatus.cancelled,
        ),
        disposeRejected: (_) {},
        invoke: () async {
          try {
            final response = await channel.invokeMethod<Object?>(
              method,
              <String, Object?>{
                'protocolVersion': toolboxSecureSecretProtocolVersion,
                'handle': lease.handleForNativePlatformUse,
                'title': effectiveReveal.title,
                'dismissLabel': effectiveReveal.dismissLabel,
                'ttlSeconds': effectiveReveal.maximumDuration.inSeconds,
              },
            );
            return decodeSecureSecretActionResult(response);
          } on MissingPluginException {
            return const ToolboxSecureSecretActionResult(
              status: ToolboxSecureSecretActionStatus.unavailable,
            );
          }
        },
      );
      return result;
    } finally {
      lease.dispose();
    }
  }

  /// Requests immediate teardown of the active native prompt or reveal.
  /// This call is intentionally independent of the prompt coordinator so a
  /// lifecycle observer can cancel an in-flight native method call.
  Future<ToolboxSecureSecretActionResult> cancelActiveSensitiveAction() async {
    try {
      final response = await channel.invokeMethod<Object?>(
        'cancelActiveSensitiveAction',
        const <String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
        },
      );
      return decodeSecureSecretActionResult(response);
    } on MissingPluginException {
      return const ToolboxSecureSecretActionResult(
        status: ToolboxSecureSecretActionStatus.unavailable,
      );
    } on PlatformException {
      return const ToolboxSecureSecretActionResult(
        status: ToolboxSecureSecretActionStatus.unavailable,
      );
    } on FormatException {
      return const ToolboxSecureSecretActionResult(
        status: ToolboxSecureSecretActionStatus.invalid,
      );
    }
  }

  Future<ToolboxSecureSecretActionResult> copyCredentialToClipboard(
    CryptoNativeCredentialHandle credential, {
    required Duration ttl,
  }) async {
    validateDuration(ttl);
    if (!HighRiskSessionPolicy.canUseSensitiveSurface ||
        HighRiskSessionPolicy.enabled) {
      return const ToolboxSecureSecretActionResult(
        status: ToolboxSecureSecretActionStatus.unavailable,
      );
    }
    return _copyCredentialToClipboard(credential, ttl: ttl);
  }

  /// Writes a handle-owned secret only after the caller has completed the
  /// explicit, single-use sensitive-exit confirmation flow.
  Future<ToolboxSecureSecretActionResult>
  copyCredentialToClipboardWithExitAuthorization(
    CryptoNativeCredentialHandle credential, {
    required SensitiveClipboardExitAuthorization authorization,
  }) async {
    final ttl = authorization.ttl;
    validateDuration(ttl);
    if (!HighRiskSessionPolicy.canUseSensitiveSurface ||
        HighRiskSessionPolicy.enabled &&
            ttl > HighRiskSessionPolicy.maximumClipboardTtl ||
        !authorization.consume()) {
      return const ToolboxSecureSecretActionResult(
        status: ToolboxSecureSecretActionStatus.unavailable,
      );
    }
    return _copyCredentialToClipboard(credential, ttl: ttl);
  }

  Future<ToolboxSecureSecretActionResult> _copyCredentialToClipboard(
    CryptoNativeCredentialHandle credential, {
    required Duration ttl,
  }) async {
    final lease = credential.duplicate();
    try {
      final response = await channel.invokeMethod<Object?>(
        'copyCredentialToClipboard',
        <String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
          'handle': lease.handleForNativePlatformUse,
          'ttlSeconds': ttl.inSeconds,
        },
      );
      return decodeSecureSecretActionResult(response);
    } on MissingPluginException {
      return const ToolboxSecureSecretActionResult(
        status: ToolboxSecureSecretActionStatus.unavailable,
      );
    } finally {
      lease.dispose();
    }
  }

  /// Clears clipboard content previously written by this service.
  ///
  /// Native implementations verify that their last clipboard lease still
  /// owns the current platform content before clearing it. This operation is
  /// idempotent and must never erase clipboard content copied afterwards.
  Future<ToolboxSecureSecretActionResult> clearOwnedClipboard() async {
    try {
      final response = await channel.invokeMethod<Object?>(
        'clearOwnedClipboard',
        <String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
        },
      );
      return decodeSecureSecretActionResult(response);
    } on MissingPluginException {
      return const ToolboxSecureSecretActionResult(
        status: ToolboxSecureSecretActionStatus.unavailable,
      );
    }
  }

  Future<ToolboxSecureSecretPasteResult> pasteClipboardIntoSession(
    SecureInputSession session,
  ) async {
    if (!HighRiskSessionPolicy.canUseSensitiveSurface) {
      return const ToolboxSecureSecretPasteResult(
        status: ToolboxSecureSecretPasteStatus.unavailable,
      );
    }
    if (!session.isActive) {
      return const ToolboxSecureSecretPasteResult(
        status: ToolboxSecureSecretPasteStatus.invalid,
      );
    }
    final snapshot = session.snapshot;
    try {
      final response = await channel.invokeMethod<Object?>(
        'pasteCredential',
        <String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
          'handle': session.opaqueHandleForPlatformUse,
          'startScalarOffset': snapshot.cursorScalarOffset,
          'endScalarOffset': snapshot.cursorScalarOffset,
          'maxUtf8Bytes': session.maximumUtf8Bytes,
        },
      );
      final result = decodeSecureSecretPasteResult(response);
      final edit = result.edit;
      if (result.completed && edit != null) {
        session.synchronizeExternalEdit(edit);
      }
      return result;
    } on MissingPluginException {
      return const ToolboxSecureSecretPasteResult(
        status: ToolboxSecureSecretPasteStatus.unavailable,
      );
    } on SecureSecretProtocolException {
      return const ToolboxSecureSecretPasteResult(
        status: ToolboxSecureSecretPasteStatus.invalid,
      );
    } on Object {
      return const ToolboxSecureSecretPasteResult(
        status: ToolboxSecureSecretPasteStatus.unavailable,
      );
    }
  }
}
