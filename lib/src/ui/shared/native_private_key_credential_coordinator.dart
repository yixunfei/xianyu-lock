import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import '../../core/crypto/crypto_types.dart';
import '../../services/crypto_native/crypto_native.dart';
import '../../services/toolbox_native_prompt_interaction.dart';
import '../../services/toolbox_secure_secret.dart';
import 'crypto_tool_widgets.dart';
import 'native_credential_prompt_copy.dart';
import 'secure_memory_consent_coordinator.dart';

typedef NativePrivateKeyCredentialPrompt =
    Future<CryptoNativeCredentialHandle?> Function({
      required bool confirmation,
    });

/// Acquires private-key credentials exclusively through the native secure
/// editor and returns only opaque Rust-owned handles to Dart.
final class NativePrivateKeyCredentialCoordinator {
  NativePrivateKeyCredentialCoordinator({
    ToolboxSecureSecretService? service,
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
    SecureMemoryConsentController? memoryConsent,
    this.promptForTesting,
  }) : _service = service == null
           ? ToolboxSecureSecretService(
               promptInteractionCoordinator: promptInteractionCoordinator,
             )
           : promptInteractionCoordinator == null
           ? service
           : service.withPromptInteractionCoordinator(
               promptInteractionCoordinator,
             ),
       memoryConsent = memoryConsent ?? SecureMemoryConsentController();

  static const int maximumUtf8Bytes = 1024;
  static const int minimumUnicodeScalars = 1;

  final ToolboxSecureSecretService _service;
  final NativePrivateKeyCredentialPrompt? promptForTesting;
  final SecureMemoryConsentController memoryConsent;

  Future<bool> ensureMemoryProtection({
    required BuildContext context,
    int? knownCredentialBytes,
  }) async {
    if (promptForTesting != null) {
      return true;
    }
    return await _admitNativeInput(context, knownCredentialBytes) != null;
  }

  Future<CryptoNativeCredentialHandle?> prompt({
    required BuildContext context,
    required bool confirmation,
    bool creating = false,
  }) async {
    final testingPrompt = promptForTesting;
    if (testingPrompt != null) {
      return _validateOwned(await testingPrompt(confirmation: confirmation));
    }
    final maximumBytes = await _admitNativeInput(context);
    if (maximumBytes == null || !context.mounted) {
      return null;
    }
    final credential = confirmation
        ? await _promptConfirmed(context, maximumBytes, creating: creating)
        : await _promptSingle(
            context,
            maximumBytes,
            confirmation: false,
            creating: creating,
          );
    if (!creating || credential == null) {
      return credential;
    }
    if (!context.mounted) {
      credential.dispose();
      return null;
    }
    final strength = CryptoNative.credentialStrength(credential);
    if (strength.index >= CryptoNativeCredentialStrength.reasonable.index ||
        await confirmCryptoToolWeakPassphraseRisk(context)) {
      return credential;
    }
    credential.dispose();
    return null;
  }

  Future<int?> _admitNativeInput(
    BuildContext context, [
    int? knownCredentialBytes,
  ]) async {
    if (kIsWeb) {
      throw ToolboxCryptoException(
        cryptoToolText(
          context,
          'toolbox.crypto.secure_input.error.platform_required',
        ),
      );
    }
    final capabilities = await _service.capabilities();
    final maximumBytes = math.min(
      maximumUtf8Bytes,
      capabilities.maximumUtf8Bytes,
    );
    if (!context.mounted) {
      return null;
    }
    if (!capabilities.available || maximumBytes <= 0) {
      throw ToolboxCryptoException(
        nativeCredentialCapabilitiesFailureMessage(context, capabilities),
      );
    }
    final admitted = await memoryConsent.ensureCredentialProtection(
      context: context,
      credentialBytes: maximumBytes,
      knownCredentialBytes: knownCredentialBytes,
    );
    return admitted ? maximumBytes : null;
  }

  Future<CryptoNativeCredentialHandle?> _promptConfirmed(
    BuildContext context,
    int maximumBytes, {
    required bool creating,
  }) async {
    CryptoNativeCredentialHandle? first;
    CryptoNativeCredentialHandle? second;
    var retainFirst = false;
    try {
      first = await _promptSingle(
        context,
        maximumBytes,
        confirmation: false,
        creating: creating,
      );
      if (first == null || !context.mounted) {
        return null;
      }
      second = await _promptSingle(
        context,
        maximumBytes,
        confirmation: true,
        creating: creating,
      );
      if (second == null) {
        return null;
      }
      if (!context.mounted) {
        return null;
      }
      if (!first.equals(second)) {
        throw ToolboxCryptoException(
          cryptoToolText(context, 'toolbox.crypto.secure_input.error.mismatch'),
        );
      }
      retainFirst = true;
      return first;
    } finally {
      second?.dispose();
      if (!retainFirst) {
        first?.dispose();
      }
    }
  }

  Future<CryptoNativeCredentialHandle?> _promptSingle(
    BuildContext context,
    int maximumBytes, {
    required bool confirmation,
    required bool creating,
  }) async {
    if (!context.mounted) {
      return null;
    }
    final copy = NativeCredentialPromptCopy.resolve(
      context: context,
      purpose: creating
          ? NativeCryptoCredentialPurpose.privateKeyCreate
          : NativeCryptoCredentialPurpose.privateKeyAccess,
      confirmation: confirmation,
      allowEmpty: false,
    );
    final result = await _service.promptCredential(
      ToolboxSecureSecretPrompt(
        title: copy.title,
        message: copy.message,
        confirmLabel: MaterialLocalizations.of(context).okButtonLabel,
        cancelLabel: MaterialLocalizations.of(context).cancelButtonLabel,
        invalidLabel: copy.invalidLabel,
        maximumUtf8Bytes: maximumBytes,
      ),
    );
    if (!context.mounted) {
      result.credential?.dispose();
      return null;
    }
    if (result.status == ToolboxSecureSecretStatus.cancelled) {
      return null;
    }
    final credential = result.credential;
    if (result.status != ToolboxSecureSecretStatus.accepted ||
        credential == null) {
      throw ToolboxCryptoException(
        nativeCredentialInputFailureMessage(context, result),
      );
    }
    if (credential.unicodeScalarLength >= minimumUnicodeScalars &&
        credential.utf8Length <= maximumUtf8Bytes) {
      return credential;
    }
    credential.dispose();
    throw ToolboxCryptoException(copy.invalidLabel);
  }

  CryptoNativeCredentialHandle? _validateOwned(
    CryptoNativeCredentialHandle? credential,
  ) {
    if (credential == null) {
      return null;
    }
    if (credential.unicodeScalarLength >= minimumUnicodeScalars &&
        credential.utf8Length <= maximumUtf8Bytes) {
      return credential;
    }
    credential.dispose();
    throw const ToolboxCryptoException(
      'Private key passphrase is empty or exceeds the maximum length.',
    );
  }
}
