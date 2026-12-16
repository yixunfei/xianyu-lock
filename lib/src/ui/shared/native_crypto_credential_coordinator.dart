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

export 'native_credential_prompt_copy.dart';

final class NativeCryptoCredentialResult {
  const NativeCryptoCredentialResult._({
    required this.accepted,
    required this.credential,
  });

  const NativeCryptoCredentialResult.cancelled()
    : this._(accepted: false, credential: null);

  const NativeCryptoCredentialResult.accepted(
    CryptoNativeCredentialHandle? credential,
  ) : this._(accepted: true, credential: credential);

  final bool accepted;
  final CryptoNativeCredentialHandle? credential;

  void dispose() => credential?.dispose();
}

typedef NativeCryptoCredentialPrompt =
    Future<NativeCryptoCredentialResult> Function({
      required bool confirmation,
      required bool allowEmpty,
      required int minimumUnicodeScalars,
    });

/// Acquires an Argon2 credential through the platform-native secure editor.
///
/// The coordinator probes both the credential/key region and the Argon2
/// workspace before native input begins. Plaintext never crosses the platform
/// channel; Dart receives only an opaque Rust handle and public length data.
final class NativeCryptoCredentialCoordinator {
  NativeCryptoCredentialCoordinator({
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

  static const int maximumUtf8Bytes = 16 * 1024;
  final ToolboxSecureSecretService _service;
  final SecureMemoryConsentController memoryConsent;
  final NativeCryptoCredentialPrompt? promptForTesting;

  /// Revalidates the native credential region and Argon2 workspace for a KDF
  /// descriptor that was only available after authenticated envelope inspect.
  Future<bool> ensureMemoryProtection({
    required BuildContext context,
    required int argon2MemoryKib,
    int? knownCredentialBytes,
  }) async {
    if (promptForTesting != null) {
      return true;
    }
    return await _admitNativeInput(
          context,
          argon2MemoryKib,
          knownCredentialBytes,
        ) !=
        null;
  }

  Future<NativeCryptoCredentialResult> prompt({
    required BuildContext context,
    required int argon2MemoryKib,
    required bool confirmation,
    required bool allowEmpty,
    required int minimumUnicodeScalars,
    NativeCryptoCredentialPurpose purpose =
        NativeCryptoCredentialPurpose.genericAccess,
    bool warnIfWeak = false,
  }) async {
    if (minimumUnicodeScalars < 0) {
      throw ArgumentError.value(minimumUnicodeScalars, 'minimumUnicodeScalars');
    }
    final testingPrompt = promptForTesting;
    if (testingPrompt != null) {
      return _validateOwned(
        await testingPrompt(
          confirmation: confirmation,
          allowEmpty: allowEmpty,
          minimumUnicodeScalars: minimumUnicodeScalars,
        ),
        allowEmpty: allowEmpty,
        minimumUnicodeScalars: minimumUnicodeScalars,
        invalidMessage: null,
      );
    }
    final maximumBytes = await _admitNativeInput(context, argon2MemoryKib);
    if (maximumBytes == null || !context.mounted) {
      return const NativeCryptoCredentialResult.cancelled();
    }
    final result = confirmation
        ? _promptConfirmed(
            context,
            maximumBytes,
            allowEmpty: allowEmpty,
            minimumUnicodeScalars: minimumUnicodeScalars,
            purpose: purpose,
          )
        : _promptSingle(
            context,
            maximumBytes,
            confirmation: false,
            allowEmpty: allowEmpty,
            minimumUnicodeScalars: minimumUnicodeScalars,
            purpose: purpose,
          );
    final acquired = await result;
    if (!context.mounted) {
      acquired.dispose();
      return const NativeCryptoCredentialResult.cancelled();
    }
    return _approveStrengthIfRequired(
      context,
      acquired,
      warnIfWeak: warnIfWeak,
    );
  }

  Future<int?> _admitNativeInput(
    BuildContext context,
    int argon2MemoryKib, [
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
    final admitted = await memoryConsent
        .ensureCredentialAndOptionalKdfProtection(
          context: context,
          credentialBytes: maximumBytes,
          knownCredentialBytes: knownCredentialBytes,
          argon2MemoryKib: argon2MemoryKib,
        );
    return admitted ? maximumBytes : null;
  }

  Future<NativeCryptoCredentialResult> _promptConfirmed(
    BuildContext context,
    int maximumBytes, {
    required bool allowEmpty,
    required int minimumUnicodeScalars,
    required NativeCryptoCredentialPurpose purpose,
  }) async {
    NativeCryptoCredentialResult? first;
    NativeCryptoCredentialResult? second;
    var retainFirst = false;
    try {
      first = await _promptSingle(
        context,
        maximumBytes,
        confirmation: false,
        allowEmpty: allowEmpty,
        minimumUnicodeScalars: minimumUnicodeScalars,
        purpose: purpose,
      );
      if (!first.accepted || !context.mounted) {
        return const NativeCryptoCredentialResult.cancelled();
      }
      second = await _promptSingle(
        context,
        maximumBytes,
        confirmation: true,
        allowEmpty: allowEmpty,
        minimumUnicodeScalars: minimumUnicodeScalars,
        purpose: purpose,
      );
      if (!second.accepted) {
        return const NativeCryptoCredentialResult.cancelled();
      }
      if (!context.mounted) {
        return const NativeCryptoCredentialResult.cancelled();
      }
      final firstCredential = first.credential;
      final secondCredential = second.credential;
      final matches = firstCredential == null
          ? secondCredential == null
          : secondCredential != null &&
                firstCredential.equals(secondCredential);
      if (!matches) {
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

  Future<NativeCryptoCredentialResult> _promptSingle(
    BuildContext context,
    int maximumBytes, {
    required bool confirmation,
    required bool allowEmpty,
    required int minimumUnicodeScalars,
    required NativeCryptoCredentialPurpose purpose,
  }) async {
    if (!context.mounted) {
      return const NativeCryptoCredentialResult.cancelled();
    }
    final copy = NativeCredentialPromptCopy.resolve(
      context: context,
      purpose: purpose,
      confirmation: confirmation,
      allowEmpty: allowEmpty,
    );
    final result = await _service.promptCredential(
      ToolboxSecureSecretPrompt(
        title: copy.title,
        message: copy.message,
        confirmLabel: MaterialLocalizations.of(context).okButtonLabel,
        cancelLabel: MaterialLocalizations.of(context).cancelButtonLabel,
        invalidLabel: copy.invalidLabel,
        maximumUtf8Bytes: maximumBytes,
        allowEmpty: allowEmpty,
      ),
    );
    if (!context.mounted) {
      result.credential?.dispose();
      return const NativeCryptoCredentialResult.cancelled();
    }
    if (result.status == ToolboxSecureSecretStatus.cancelled) {
      return const NativeCryptoCredentialResult.cancelled();
    }
    if (result.status != ToolboxSecureSecretStatus.accepted ||
        result.credential == null) {
      throw ToolboxCryptoException(
        nativeCredentialInputFailureMessage(context, result),
      );
    }
    return _validateOwned(
      NativeCryptoCredentialResult.accepted(result.credential),
      allowEmpty: allowEmpty,
      minimumUnicodeScalars: minimumUnicodeScalars,
      invalidMessage: copy.invalidLabel,
    );
  }

  NativeCryptoCredentialResult _validateOwned(
    NativeCryptoCredentialResult result, {
    required bool allowEmpty,
    required int minimumUnicodeScalars,
    required String? invalidMessage,
  }) {
    if (!result.accepted) {
      return result;
    }
    final credential = result.credential;
    if (credential == null) {
      if (allowEmpty) {
        return result;
      }
      throw ToolboxCryptoException(invalidMessage ?? 'Passphrase is required.');
    }
    if (credential.utf8Length == 0 && allowEmpty) {
      credential.dispose();
      return const NativeCryptoCredentialResult.accepted(null);
    }
    if (credential.utf8Length <= maximumUtf8Bytes &&
        credential.unicodeScalarLength >= minimumUnicodeScalars) {
      return result;
    }
    credential.dispose();
    throw ToolboxCryptoException(
      invalidMessage ?? 'Protected credential is invalid.',
    );
  }

  Future<NativeCryptoCredentialResult> _approveStrengthIfRequired(
    BuildContext context,
    NativeCryptoCredentialResult result, {
    required bool warnIfWeak,
  }) async {
    final credential = result.credential;
    if (!result.accepted || !warnIfWeak || credential == null) {
      return result;
    }
    final strength = CryptoNative.credentialStrength(credential);
    if (strength.index >= CryptoNativeCredentialStrength.reasonable.index) {
      return result;
    }
    if (await confirmCryptoToolWeakPassphraseRisk(context)) {
      return result;
    }
    result.dispose();
    return const NativeCryptoCredentialResult.cancelled();
  }
}
