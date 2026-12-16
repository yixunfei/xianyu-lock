import 'dart:math' as math;

import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

const int _maximumPrivateKeyPassphraseBytes = 1024;
const int _minimumPrivateKeyPassphraseScalars = 1;

mixin AsymmetricPageCredentials<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<CryptoNativeCredentialHandle?> asymmetricPromptPrivateKeyCredential({
    required bool confirmation,
    bool creating = false,
  }) async {
    if (asymmetricPickerCoordinator.active != null ||
        asymmetricAccessPromptGuard.isPromptActive ||
        asymmetricNativePromptCoordinator.active != null) {
      throw ToolboxCryptoException(
        cryptoToolText(context, 'toolbox.crypto.secure_input.error.busy'),
      );
    }
    final testingPrompt = widget.credentialPromptForTesting;
    if (testingPrompt != null) {
      final credential = await testingPrompt(confirmation: confirmation);
      if (!mounted) {
        credential?.dispose();
        return null;
      }
      try {
        _validateCredential(credential);
        return credential;
      } catch (_) {
        credential?.dispose();
        rethrow;
      }
    }
    if (kIsWeb) {
      throw ToolboxCryptoException(
        cryptoToolText(
          context,
          'toolbox.crypto.secure_input.error.platform_required',
        ),
      );
    }
    final capabilities = await asymmetricSecureSecretService.capabilities();
    final maximumBytes = math.min(
      _maximumPrivateKeyPassphraseBytes,
      capabilities.maximumUtf8Bytes,
    );
    if (!mounted) {
      return null;
    }
    if (!capabilities.available || maximumBytes <= 0) {
      throw ToolboxCryptoException(
        nativeCredentialCapabilitiesFailureMessage(context, capabilities),
      );
    }
    if (!mounted) {
      return null;
    }
    if (!await asymmetricMemoryConsent.ensureCredentialProtection(
      context: context,
      credentialBytes: maximumBytes,
    )) {
      return null;
    }
    if (!mounted) {
      return null;
    }
    if (asymmetricPickerCoordinator.active != null ||
        asymmetricAccessPromptGuard.isPromptActive) {
      throw ToolboxCryptoException(
        cryptoToolText(context, 'toolbox.crypto.secure_input.error.busy'),
      );
    }
    final credential = confirmation
        ? await _promptConfirmedCredential(maximumBytes, creating: creating)
        : await _promptSingleCredential(
            maximumBytes,
            confirmation: false,
            creating: creating,
          );
    if (!creating || credential == null) {
      return credential;
    }
    if (!mounted) {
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

  Future<CryptoNativeCredentialHandle?> _promptConfirmedCredential(
    int maximumBytes, {
    required bool creating,
  }) async {
    CryptoNativeCredentialHandle? first;
    CryptoNativeCredentialHandle? second;
    var retainFirst = false;
    try {
      first = await _promptSingleCredential(
        maximumBytes,
        confirmation: false,
        creating: creating,
      );
      if (first == null) {
        return null;
      }
      second = await _promptSingleCredential(
        maximumBytes,
        confirmation: true,
        creating: creating,
      );
      if (second == null) {
        return null;
      }
      if (!mounted) {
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

  Future<CryptoNativeCredentialHandle?> _promptSingleCredential(
    int maximumBytes, {
    required bool confirmation,
    required bool creating,
  }) async {
    if (!mounted) {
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
    final result = await asymmetricSecureSecretService.promptCredential(
      ToolboxSecureSecretPrompt(
        title: copy.title,
        message: copy.message,
        confirmLabel: MaterialLocalizations.of(context).okButtonLabel,
        cancelLabel: MaterialLocalizations.of(context).cancelButtonLabel,
        invalidLabel: copy.invalidLabel,
        maximumUtf8Bytes: maximumBytes,
      ),
    );
    if (!mounted) {
      result.credential?.dispose();
      return null;
    }
    if (result.status == ToolboxSecureSecretStatus.cancelled) {
      return null;
    }
    if (result.status != ToolboxSecureSecretStatus.accepted ||
        result.credential == null) {
      throw ToolboxCryptoException(
        nativeCredentialInputFailureMessage(context, result),
      );
    }
    final credential = result.credential!;
    try {
      _validateCredential(credential);
      return credential;
    } catch (_) {
      credential.dispose();
      rethrow;
    }
  }

  void _validateCredential(CryptoNativeCredentialHandle? credential) {
    if (credential == null) {
      return;
    }
    if (credential.unicodeScalarLength < _minimumPrivateKeyPassphraseScalars ||
        credential.utf8Length > _maximumPrivateKeyPassphraseBytes) {
      throw ToolboxCryptoException(
        cryptoToolText(context, 'toolbox.crypto.secure_input.invalid_required'),
      );
    }
  }
}
