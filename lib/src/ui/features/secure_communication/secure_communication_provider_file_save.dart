// Public injection parameters intentionally map to private fields.
// ignore_for_file: prefer_initializing_formals

import 'package:flutter/foundation.dart';

import '../../../services/secure_communication_recorded_file_save.dart';
import '../../../services/secure_communication_file_verification.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../shared/crypto_picker/crypto_save_support.dart';

/// Owns one picker interaction and cancels only that interaction, including
/// when another tool has replaced the page's active picker.
final class SecureCommunicationProviderFileSave
    implements SecureCommunicationFileSaveOperation {
  SecureCommunicationProviderFileSave({
    required this.coordinator,
    required this.title,
    required this.kind,
  }) : _picker = null,
       _verifyProvider = verifyCommunicationSavedPath,
       _platformWritesBytes = null,
       _pickerTimeout = const Duration(seconds: 60);

  @visibleForTesting
  SecureCommunicationProviderFileSave.withPicker({
    required this.coordinator,
    required this.title,
    required this.kind,
    required CryptoSavePickerForTesting picker,
    required bool platformWritesBytes,
    CryptoProviderSaveVerifier verifyProvider = verifyCommunicationSavedPath,
    Duration pickerTimeout = const Duration(seconds: 60),
  }) : _picker = picker,
       _verifyProvider = verifyProvider,
       _platformWritesBytes = platformWritesBytes,
       _pickerTimeout = pickerTimeout;

  final ToolboxPickerInteractionCoordinator coordinator;
  final String title;
  final String kind;
  final CryptoSavePickerForTesting? _picker;
  final CryptoProviderSaveVerifier _verifyProvider;
  final bool? _platformWritesBytes;
  final Duration _pickerTimeout;
  ToolboxPickerInteraction? _interaction;
  bool _used = false;
  bool _cancelled = false;

  @override
  Future<ToolboxPickerSaveResult> save(
    Uint8List bytes, {
    required bool Function() isCurrent,
    Future<void> Function()? revalidate,
  }) {
    if (_used || _cancelled || !isCurrent()) {
      return Future.value(
        const ToolboxPickerSaveResult(
          outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
          displayedName: null,
          platformCopyIrrevocable: false,
        ),
      );
    }
    _used = true;
    final previous = coordinator.active;
    final pending = saveCryptoBytesPurposeBound(
      interactionCoordinator: coordinator,
      purpose: 'communication-artifact-export',
      dialogTitle: title,
      fileName: '$kind.cvtcomm',
      extension: 'cvtcomm',
      bytes: bytes,
      fallbackSegments: const ['secure-communication', 'exports'],
      fallbackFileName: '$kind.cvtcomm',
      isCurrent: () => !_cancelled && isCurrent(),
      pickerForTesting: _picker,
      platformWritesBytesForTesting: _platformWritesBytes,
      pickerTimeout: _pickerTimeout,
      verifyProviderSave: (destination, expected, current) async {
        await revalidate?.call().timeout(const Duration(seconds: 5));
        if (!current()) return false;
        return _verifyProvider(destination, expected, current);
      },
    );
    final active = coordinator.active;
    if (!identical(previous, active)) _interaction = active;
    return pending;
  }

  @override
  Future<void> cancel() async {
    _cancelled = true;
    final interaction = _interaction;
    if (interaction != null) coordinator.cancel(interaction);
  }
}
