import 'dart:typed_data';

import 'package:flutter/material.dart';

import '../../../features/password_derivation/infrastructure/password_derivation_backend.dart';
import '../../../features/password_derivation/infrastructure/password_derivation_biometrics.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../shared/crypto_picker/crypto_open_picker.dart';
import '../../shared/crypto_picker/crypto_save_support.dart';
import '../../shared/native_crypto_credential_coordinator.dart';
import '../../shared/sensitive_ui_operation_epoch.dart';
import 'fingerprint_mapping_controls.dart';

/// One export at a time. Release credentials before opening the file picker.
final class FingerprintKeyExport {
  FingerprintKeyExport({VoidCallback? onFocusRecovered})
    : _picker = createCryptoPickerInteractionCoordinator(
        onFocusRecovered: onFocusRecovered,
      );

  final ToolboxPickerInteractionCoordinator _picker;
  final _guard = ToolboxPickerSoftBoundaryGuard();
  CryptoNativeCredentialHandle? _passphrase, _factor;

  bool preserveLifecycle(AppLifecycleState state, VoidCallback abandoned) {
    _picker.updateLifecycle(cryptoPickerHostLifecycle(state));
    return preserveSensitiveUiForPickerLifecycle(
      state: state,
      guard: _guard,
      coordinators: [_picker],
      shouldClearAfterAbandonment: _abandoned,
      onAbandoned: abandoned,
    );
  }

  bool preserveFocus(bool focused, VoidCallback abandoned) {
    _picker.updateViewFocused(focused);
    return preserveSensitiveUiForPickerFocus(
      focused: focused,
      guard: _guard,
      coordinators: [_picker],
      shouldClearAfterAbandonment: _abandoned,
      onAbandoned: abandoned,
    );
  }

  bool _abandoned() =>
      !_picker.isDisposed &&
      !_picker.hostReady &&
      !_guard.hasControlledBoundary([_picker]);

  void _release() {
    _passphrase?.dispose();
    _factor?.dispose();
    _passphrase = _factor = null;
  }

  void cancel() {
    _release();
    _picker.reset();
  }

  void dispose() {
    _guard.dispose();
    _picker.dispose();
    _release();
  }

  Future<ToolboxPickerSaveOutcome?> run({
    required BuildContext context,
    required FingerprintKeyMode mode,
    required String salt,
    required NativeCryptoCredentialCoordinator input,
    required PasswordDerivationBackend backend,
    required PasswordDerivationBiometrics biometrics,
    required bool Function() isCurrent,
    CryptoSavePickerForTesting? pickerForTesting,
  }) async {
    final reason = mappingText(context, 'save');
    final title = mappingText(context, mode.name);
    final name = 'cvt-${mode.name}-${salt.substring(0, 10)}.bin';
    Uint8List? bytes;
    try {
      try {
        if (mode == FingerprintKeyMode.combined) {
          final result = await input.prompt(
            context: context,
            argon2MemoryKib: mode.memoryKib,
            confirmation: true,
            allowEmpty: false,
            minimumUnicodeScalars: 1,
            purpose: NativeCryptoCredentialPurpose.keyDerivation,
            warnIfWeak: true,
          );
          _passphrase = result.credential;
          if (!result.accepted || _passphrase == null) return null;
        } else if (!await input.ensureMemoryProtection(
          context: context,
          argon2MemoryKib: 0,
          knownCredentialBytes: 43,
        )) {
          return null;
        }
        if (!isCurrent()) return null;
        _factor = await biometrics.unlock(salt, reason);
        if (!isCurrent()) return null;
        if (_factor == null) throw StateError('Mapping unlock failed.');
        bytes = await backend.mapKeyFile(
          mode: mode,
          profileSalt: salt,
          factor: _factor!,
          passphrase: _passphrase,
        );
      } finally {
        _release();
      }
      if (!isCurrent()) return null;
      if (bytes.length != FingerprintKeyMode.byteLength) {
        throw const FormatException('Invalid mapped key size.');
      }
      final saved = await saveCryptoBytesPurposeBound(
        interactionCoordinator: _picker,
        useAndroidDocumentSave: true,
        requireProviderReadback: true,
        allowLocalFallback: false,
        purpose: 'fingerprint-mapping-export',
        dialogTitle: title,
        fileName: name,
        extension: 'bin',
        bytes: bytes,
        fallbackSegments: const [],
        fallbackFileName: name,
        isCurrent: isCurrent,
        pickerForTesting: pickerForTesting,
      );
      return saved.outcome;
    } finally {
      wipeCryptoBytes(bytes);
    }
  }
}
