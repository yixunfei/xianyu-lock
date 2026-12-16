import 'package:flutter/material.dart';

import '../../services/toolbox_secure_secret.dart';
import 'crypto_tool_widgets.dart';

/// User-facing context for one native symmetric-credential prompt.
///
/// Keeping this separate from the platform protocol prevents the native
/// editor from falling back to a generic developer-oriented message when the
/// same secure input component is reused by different tools.
enum NativeCryptoCredentialPurpose {
  genericCreate,
  genericAccess,
  fileEncrypt,
  fileDecrypt,
  textEncrypt,
  textDecrypt,
  mediaEncrypt,
  mediaDecrypt,
  steganographyHiddenWrite,
  steganographyCoverWrite,
  steganographyReveal,
  veraCryptCreate,
  veraCryptHiddenCreate,
  veraCryptUnlock,
  keyDerivation,
  secretSharingDefinition,
  privateKeyCreate,
  privateKeyAccess,
}

extension NativeCryptoCredentialPurposeCopy on NativeCryptoCredentialPurpose {
  bool get createsCredential => switch (this) {
    NativeCryptoCredentialPurpose.genericCreate ||
    NativeCryptoCredentialPurpose.fileEncrypt ||
    NativeCryptoCredentialPurpose.textEncrypt ||
    NativeCryptoCredentialPurpose.mediaEncrypt ||
    NativeCryptoCredentialPurpose.steganographyHiddenWrite ||
    NativeCryptoCredentialPurpose.steganographyCoverWrite ||
    NativeCryptoCredentialPurpose.veraCryptCreate ||
    NativeCryptoCredentialPurpose.veraCryptHiddenCreate ||
    NativeCryptoCredentialPurpose.keyDerivation ||
    NativeCryptoCredentialPurpose.secretSharingDefinition ||
    NativeCryptoCredentialPurpose.privateKeyCreate => true,
    _ => false,
  };

  String operationLabel(BuildContext context) =>
      cryptoToolText(context, switch (this) {
        NativeCryptoCredentialPurpose.genericCreate ||
        NativeCryptoCredentialPurpose.genericAccess =>
          'toolbox.crypto.secure_input.operation.general',
        NativeCryptoCredentialPurpose.fileEncrypt =>
          'toolbox.crypto.secure_input.operation.file_encrypt',
        NativeCryptoCredentialPurpose.fileDecrypt =>
          'toolbox.crypto.secure_input.operation.file_decrypt',
        NativeCryptoCredentialPurpose.textEncrypt =>
          'toolbox.crypto.secure_input.operation.text_encrypt',
        NativeCryptoCredentialPurpose.textDecrypt =>
          'toolbox.crypto.secure_input.operation.text_decrypt',
        NativeCryptoCredentialPurpose.mediaEncrypt =>
          'toolbox.crypto.secure_input.operation.media_encrypt',
        NativeCryptoCredentialPurpose.mediaDecrypt =>
          'toolbox.crypto.secure_input.operation.media_decrypt',
        NativeCryptoCredentialPurpose.steganographyHiddenWrite =>
          'toolbox.crypto.secure_input.operation.stego_hidden_write',
        NativeCryptoCredentialPurpose.steganographyCoverWrite =>
          'toolbox.crypto.secure_input.operation.stego_cover_write',
        NativeCryptoCredentialPurpose.steganographyReveal =>
          'toolbox.crypto.secure_input.operation.stego_reveal',
        NativeCryptoCredentialPurpose.veraCryptCreate =>
          'toolbox.crypto.secure_input.operation.veracrypt_create',
        NativeCryptoCredentialPurpose.veraCryptHiddenCreate =>
          'toolbox.crypto.secure_input.operation.veracrypt_hidden_create',
        NativeCryptoCredentialPurpose.veraCryptUnlock =>
          'toolbox.crypto.secure_input.operation.veracrypt_unlock',
        NativeCryptoCredentialPurpose.keyDerivation =>
          'toolbox.crypto.secure_input.operation.key_derivation',
        NativeCryptoCredentialPurpose.secretSharingDefinition =>
          'toolbox.crypto.secure_input.operation.secret_sharing_definition',
        NativeCryptoCredentialPurpose.privateKeyCreate =>
          'toolbox.crypto.secure_input.operation.private_key_create',
        NativeCryptoCredentialPurpose.privateKeyAccess =>
          'toolbox.crypto.secure_input.operation.private_key_access',
      });
}

final class NativeCredentialPromptCopy {
  const NativeCredentialPromptCopy({
    required this.title,
    required this.message,
    required this.invalidLabel,
  });

  final String title;
  final String message;
  final String invalidLabel;

  factory NativeCredentialPromptCopy.resolve({
    required BuildContext context,
    required NativeCryptoCredentialPurpose purpose,
    required bool confirmation,
    required bool allowEmpty,
  }) {
    final operation = purpose.operationLabel(context);
    final params = <String, Object?>{'operation': operation};
    final titleKey = confirmation
        ? 'toolbox.crypto.secure_input.confirm_title'
        : purpose.createsCredential
        ? 'toolbox.crypto.secure_input.create_title'
        : 'toolbox.crypto.secure_input.access_title';
    final messageKey = confirmation
        ? 'toolbox.crypto.secure_input.confirm_message'
        : purpose.createsCredential
        ? 'toolbox.crypto.secure_input.create_message'
        : 'toolbox.crypto.secure_input.access_message';
    return NativeCredentialPromptCopy(
      title: cryptoToolText(context, titleKey, params: params),
      message: cryptoToolText(context, messageKey, params: params),
      invalidLabel: cryptoToolText(
        context,
        allowEmpty
            ? 'toolbox.crypto.secure_input.invalid_optional'
            : 'toolbox.crypto.secure_input.invalid_required',
      ),
    );
  }
}

String nativeCredentialInputFailureMessage(
  BuildContext context,
  ToolboxSecureSecretResult result,
) {
  return cryptoToolText(
    context,
    nativeCredentialInputFailureKey(result),
    params: nativeCredentialInputFailureParams(result),
  );
}

String nativeCredentialCapabilitiesFailureMessage(
  BuildContext context,
  ToolboxSecureSecretCapabilities capabilities,
) {
  return cryptoToolText(
    context,
    nativeCredentialCapabilitiesFailureKey(capabilities),
    params: nativeCredentialCapabilitiesFailureParams(capabilities),
  );
}

String nativeCredentialCapabilitiesFailureKey(
  ToolboxSecureSecretCapabilities capabilities,
) => nativeCredentialInputFailureKey(
  _nativeCredentialCapabilitiesFailureResult(capabilities),
);

Map<String, Object?> nativeCredentialCapabilitiesFailureParams(
  ToolboxSecureSecretCapabilities capabilities,
) => nativeCredentialInputFailureParams(
  _nativeCredentialCapabilitiesFailureResult(capabilities),
);

Map<String, Object?> nativeCredentialInputFailureParams(
  ToolboxSecureSecretResult result,
) => <String, Object?>{
  'operation': result.diagnostic?.operation ?? 'secure_input',
  'code':
      (result.nativeCode ?? result.diagnostic?.nativeCode)?.toString() ?? 'n/a',
};

ToolboxSecureSecretResult _nativeCredentialCapabilitiesFailureResult(
  ToolboxSecureSecretCapabilities capabilities,
) => ToolboxSecureSecretResult.outcome(
  ToolboxSecureSecretStatus.unavailable,
  diagnostic: capabilities.diagnostic,
);

String nativeCredentialInputFailureKey(ToolboxSecureSecretResult result) {
  if (result.status == ToolboxSecureSecretStatus.busy ||
      result.status == ToolboxSecureSecretStatus.lockUnavailable) {
    return nativeCredentialInputFailureStatusKey(result.status);
  }
  final diagnostic = result.diagnostic;
  if (diagnostic != null) {
    return switch (diagnostic.reason) {
      ToolboxSecureInputFailureReason.displayProtectionPending =>
        'toolbox.crypto.secure_input.error.display_pending',
      ToolboxSecureInputFailureReason.displayProtectionDenied =>
        _displayProtectionFailureKey(diagnostic.operation),
      ToolboxSecureInputFailureReason.protectedDisplayUnsupported =>
        'toolbox.crypto.secure_input.error.display_unsupported',
      ToolboxSecureInputFailureReason.nativeCoreUnavailable ||
      ToolboxSecureInputFailureReason.pluginUnavailable =>
        'toolbox.crypto.secure_input.error.installation',
      ToolboxSecureInputFailureReason.navigatorUnavailable ||
      ToolboxSecureInputFailureReason.hostNotForeground =>
        'toolbox.crypto.secure_input.error.foreground',
      ToolboxSecureInputFailureReason.sessionCreationFailed ||
      ToolboxSecureInputFailureReason.keyboardInitializationFailed =>
        'toolbox.crypto.secure_input.error.session_start',
      ToolboxSecureInputFailureReason.runtimeNotInstalled ||
      ToolboxSecureInputFailureReason.runtimeBlocked =>
        'toolbox.crypto.secure_input.error.runtime',
      ToolboxSecureInputFailureReason.protocolRejected ||
      ToolboxSecureInputFailureReason.platformRejected ||
      ToolboxSecureInputFailureReason.unexpectedFailure =>
        result.nativeCode == null
            ? 'toolbox.crypto.secure_input.error.internal'
            : 'toolbox.crypto.secure_input.error.native_code',
    };
  }
  return nativeCredentialInputFailureStatusKey(result.status);
}

String _displayProtectionFailureKey(String operation) => switch (operation) {
  'screen_capture' => 'toolbox.crypto.secure_input.error.screen_capture',
  'remote_session' => 'toolbox.crypto.secure_input.error.remote_session',
  _ => 'toolbox.crypto.secure_input.error.display_denied',
};

String nativeCredentialInputFailureStatusKey(
  ToolboxSecureSecretStatus status,
) => switch (status) {
  ToolboxSecureSecretStatus.busy => 'toolbox.crypto.secure_input.error.busy',
  ToolboxSecureSecretStatus.unavailable =>
    'toolbox.crypto.secure_input.error.unavailable',
  ToolboxSecureSecretStatus.lockUnavailable =>
    'toolbox.crypto.secure_input.error.memory_protection',
  ToolboxSecureSecretStatus.invalid =>
    'toolbox.crypto.secure_input.error.invalid_request',
  ToolboxSecureSecretStatus.accepted || ToolboxSecureSecretStatus.cancelled =>
    'toolbox.crypto.secure_input.error.internal',
};
