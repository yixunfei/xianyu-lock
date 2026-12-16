import 'package:path/path.dart' as path;

import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageExport<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  ToolboxAsymmetricKeyRecord _exportSelectedRecord({
    bool requirePrivate = false,
  }) {
    final fingerprint = asymmetricSelectedManagedFingerprint;
    final record = asymmetricManagedKeys
        .where((item) => item.fingerprint == fingerprint)
        .firstOrNull;
    if (record == null || (requirePrivate && !record.hasPrivateKey)) {
      throw const ToolboxCryptoException('Select a suitable managed key.');
    }
    return record;
  }

  int _exportBeginOperation(String statusKey) {
    final epoch = asymmetricOperationEpoch.begin();
    setState(() {
      asymmetricBusy = true;
      asymmetricError = null;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.$statusKey',
      );
    });
    return epoch;
  }

  @override
  Future<void> asymmetricExportKey({required bool privateKey}) =>
      _runAsymmetricExportKey(privateKey: privateKey);

  Future<void> _runAsymmetricExportKey({required bool privateKey}) async {
    final record = _exportSelectedRecord(requirePrivate: privateKey);
    _exportBeginOperation('exporting_key');
    final exportSequence = ++asymmetricExportSequence;
    await _performAsymmetricExport(
      record: record,
      privateKey: privateKey,
      exportSequence: exportSequence,
    );
  }

  Future<void> _performAsymmetricExport({
    required ToolboxAsymmetricKeyRecord record,
    required bool privateKey,
    required int exportSequence,
  }) async {
    final dialogTitle = cryptoToolText(
      context,
      'toolbox.crypto.asymmetric.export_dialog',
    );
    Uint8List? bytes;
    CryptoNativeCredentialHandle? credential;
    CryptoNativeAsymmetricKey? privateHandle;
    try {
      if (privateKey) {
        credential = await asymmetricPromptPrivateKeyCredential(
          confirmation: false,
        );
        if (credential == null) return;
        privateHandle = await asymmetricKeyRepository
            .loadEncryptedPrivateKeyHandle(
              fingerprint: record.fingerprint,
              passphrase: credential,
            );
      } else {
        final pem = await asymmetricKeyRepository.loadPublicKey(
          record.fingerprint,
        );
        bytes = Uint8List.fromList(utf8.encode(pem));
      }
      _ensureAsymmetricExportPromptAvailable();
      final kind = privateKey ? 'private' : 'public';
      final fileName =
          'cipher_vault_${record.algorithm.id}_${record.fingerprint.substring(0, 16)}_$kind.pem';
      final result = await _saveAsymmetricExport(
        privateKey: privateKey,
        privateHandle: privateHandle,
        credential: credential,
        bytes: bytes,
        dialogTitle: dialogTitle,
        fileName: fileName,
        exportSequence: exportSequence,
      );
      if (!_isAsymmetricExportCurrent(exportSequence)) return;
      _applyAsymmetricExportResult(result);
    } catch (error) {
      _handleAsymmetricExportError(error, exportSequence);
    } finally {
      wipeCryptoBytes(bytes);
      privateHandle?.dispose();
      credential?.dispose();
      if (_isAsymmetricExportCurrent(exportSequence) && asymmetricBusy) {
        setState(() => asymmetricBusy = false);
      }
    }
  }

  void _ensureAsymmetricExportPromptAvailable() {
    if (asymmetricNativePromptCoordinator.active != null ||
        asymmetricAccessPromptGuard.isPromptActive) {
      throw const ToolboxCryptoException(
        'Another secure platform interaction is already active.',
      );
    }
  }

  Future<ToolboxPickerSaveResult> _saveAsymmetricExport({
    required bool privateKey,
    required CryptoNativeAsymmetricKey? privateHandle,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? bytes,
    required String dialogTitle,
    required String fileName,
    required int exportSequence,
  }) {
    if (privateKey) {
      return _exportPrivateKeyToNativeFile(
        handle: privateHandle!,
        passphrase: credential!,
        dialogTitle: dialogTitle,
        fileName: fileName,
        exportSequence: exportSequence,
      );
    }
    return saveCryptoBytesPurposeBound(
      interactionCoordinator: asymmetricPickerCoordinator,
      useAndroidDocumentSave: true,
      purpose: 'asymmetric-key-export-public',
      dialogTitle: dialogTitle,
      fileName: fileName,
      extension: 'pem',
      bytes: bytes!,
      fallbackSegments: const <String>['cipher_vault', 'asymmetric_keys'],
      fallbackFileName: fileName,
      isCurrent: () => _isAsymmetricExportCurrent(exportSequence),
      pickerForTesting: widget.savePickerForTesting,
      localSaveForTesting: widget.localSaveForTesting,
      platformWritesBytesForTesting: widget.platformWritesSaveBytesForTesting,
      webDownloadForTesting: widget.webDownloadForTesting,
      pickerTimeout: widget.savePickerTimeout,
      adoptionTimeout: widget.saveAdoptionTimeout,
    );
  }

  void _applyAsymmetricExportResult(ToolboxPickerSaveResult result) {
    setState(() {
      asymmetricStatusMessage =
          result.outcome == ToolboxPickerSaveOutcome.committed
          ? cryptoToolText(context, 'toolbox.crypto.asymmetric.export_success')
          : null;
      asymmetricError = result.outcome == ToolboxPickerSaveOutcome.indeterminate
          ? cryptoToolText(
              context,
              'toolbox.crypto.common.export_indeterminate',
            )
          : null;
      asymmetricBusy = false;
    });
  }

  void _handleAsymmetricExportError(Object error, int exportSequence) {
    if (_isAsymmetricExportCurrent(exportSequence)) {
      setState(() {
        asymmetricError = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.management_failed',
          params: <String, Object?>{
            'error': asymmetricFriendlyCryptoError(error),
          },
        );
        asymmetricStatusMessage = null;
        asymmetricBusy = false;
      });
    }
  }

  Future<ToolboxPickerSaveResult> _exportPrivateKeyToNativeFile({
    required CryptoNativeAsymmetricKey handle,
    required CryptoNativeCredentialHandle passphrase,
    required String dialogTitle,
    required String fileName,
    required int exportSequence,
  }) async {
    final selected = await pickCryptoSavePathPurposeBound(
      interactionCoordinator: asymmetricPickerCoordinator,
      purpose: 'asymmetric-key-export-private',
      dialogTitle: dialogTitle,
      fileName: fileName,
      extension: 'pem',
      isCurrent: () => _isAsymmetricExportCurrent(exportSequence),
      pickerForTesting: widget.savePathPickerForTesting,
      pickerTimeout: widget.savePickerTimeout,
      adoptionTimeout: widget.saveAdoptionTimeout,
    );
    String? targetPath;
    if (selected.outcome == ToolboxPickerSavePathOutcome.selected) {
      targetPath = selected.path;
    } else if (selected.outcome ==
        ToolboxPickerSavePathOutcome.fallbackRequired) {
      targetPath = await uniqueCryptoFallbackPath(
        segments: const <String>['cipher_vault', 'asymmetric_keys'],
        fileName: fileName,
        cancellationCheckpoint: () {
          if (!_isAsymmetricExportCurrent(exportSequence)) {
            throw const ToolboxSecurityWorkCancelledException();
          }
        },
      );
    }
    if (targetPath == null) {
      return const ToolboxPickerSaveResult(
        outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
        displayedName: null,
        platformCopyIrrevocable: false,
      );
    }
    final digest = handle.exportPrivateKeyToFile(
      path: targetPath,
      passphrase: passphrase,
    );
    wipeCryptoBytes(digest);
    return ToolboxPickerSaveResult(
      outcome: ToolboxPickerSaveOutcome.committed,
      displayedName: path.basename(targetPath),
      platformCopyIrrevocable: false,
    );
  }

  bool _isAsymmetricExportCurrent(int sequence) {
    return mounted &&
        asymmetricAccessUnlocked &&
        sequence == asymmetricExportSequence;
  }
}
