import 'package:path/path.dart' as path;

import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';
import 'file_crypto_output_export.dart';
import '../../../core/io/document_source_failure.dart';
import '../../shared/crypto_picker/document_source_access.dart';

mixin FileCryptoPageSession<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Future<void> fileCryptoTriggerThresholdClear(String messageKey) async {
    fileCryptoInvalidateFileCryptoOperation();
    if (!mounted) {
      return;
    }
    setState(() {
      fileCryptoWipeAndClearSensitiveState();
      fileCryptoBusy = false;
      fileCryptoError = null;
      fileCryptoStatusMessage = cryptoToolText(context, messageKey);
    });
  }

  @override
  Future<ToolboxCryptoFileKdfCost> fileCryptoInspectSelectedFileCryptoKdf({
    required String? sourcePath,
    required Uint8List? sourceBytes,
  }) async {
    Uint8List prefix;
    if (!kIsWeb && sourcePath != null) {
      if (await FileSystemEntity.type(sourcePath, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const ToolboxCryptoException('Selected file cannot be read.');
      }
      final handle = await File(sourcePath).open(mode: FileMode.read);
      try {
        prefix = await handle.read(
          ToolboxCryptoFileStreamService.headerInspectionBytes,
        );
      } finally {
        await handle.close();
      }
    } else {
      if (sourceBytes == null ||
          sourceBytes.length <
              ToolboxCryptoFileStreamService.headerInspectionBytes) {
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
      prefix = Uint8List(ToolboxCryptoFileStreamService.headerInspectionBytes)
        ..setRange(
          0,
          ToolboxCryptoFileStreamService.headerInspectionBytes,
          sourceBytes,
        );
    }
    try {
      return ToolboxCryptoFileStreamService().inspectHeaderPrefix(prefix);
    } finally {
      fileCryptoWipeBytes(prefix);
    }
  }

  @override
  Future<bool> fileCryptoConfirmFileCryptoRisks(List<String> risks) async {
    if (risks.isEmpty || !mounted) {
      return true;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) {
        return PopScope(
          canPop: false,
          child: AlertDialog(
            title: Text(
              cryptoToolText(context, 'toolbox.crypto.file.risk_title'),
            ),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Text(
                    cryptoToolText(context, 'toolbox.crypto.file.risk_intro'),
                  ),
                  const SizedBox(height: 12),
                  ...risks.map(
                    (risk) => Padding(
                      padding: const EdgeInsets.only(bottom: 10),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Icon(
                            Icons.warning_amber_rounded,
                            size: 20,
                            color: Theme.of(context).colorScheme.error,
                          ),
                          const SizedBox(width: 8),
                          Expanded(child: Text(risk)),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 4),
                  SizedBox(
                    height: 48,
                    child: OutlinedButton(
                      onPressed: () => Navigator.of(dialogContext).pop(false),
                      child: Text(
                        cryptoToolText(
                          context,
                          'toolbox.crypto.file.risk_edit',
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(height: 10),
                  SizedBox(
                    height: 48,
                    child: FilledButton(
                      onPressed: () => Navigator.of(dialogContext).pop(true),
                      child: Text(
                        cryptoToolText(
                          context,
                          'toolbox.crypto.file.risk_continue',
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
    return confirmed == true;
  }

  @override
  void fileCryptoSetError(String key, Object error) {
    if (!mounted) {
      return;
    }
    setState(() {
      fileCryptoError = cryptoToolText(
        context,
        key,
        params: <String, Object?>{
          'error': fileCryptoFriendlyCryptoError(error),
        },
      );
      fileCryptoStatusMessage = null;
    });
  }

  @override
  void fileCryptoSetPlainError(String key) {
    setState(() {
      fileCryptoError = cryptoToolText(context, key);
      fileCryptoStatusMessage = null;
    });
  }

  @override
  void fileCryptoClearSource() {
    fileCryptoInvalidateFileCryptoOperation();
    fileCryptoPublicSourceUrlController.clear();
    fileCryptoPublicSourceSha256Controller.clear();
    fileCryptoPublicSourceProgress = null;
    if (fileCryptoSourceOwnsTemporaryPath) {
      unawaited(deleteFileCryptoTemporaryOutput(fileCryptoSourcePath));
    }
    setState(() {
      fileCryptoWipeBytes(fileCryptoSourceBytes);
      fileCryptoSourceName = null;
      fileCryptoSourcePath = null;
      fileCryptoSourceOwnsTemporaryPath = false;
      fileCryptoSourceLength = null;
      fileCryptoSourceBytes = null;
      fileCryptoClearOutputOnly();
      fileCryptoError = null;
      fileCryptoStatusMessage = null;
      fileCryptoFailedAttempts = 0;
      fileCryptoSuccessfulDecrypts = 0;
    });
  }

  @override
  void fileCryptoClearKeyFiles() {
    fileCryptoInvalidateFileCryptoOperation();
    setState(() {
      fileCryptoWipeCombinedKeyFile();
      fileCryptoCombinedKeyFile = null;
      fileCryptoError = null;
      fileCryptoStatusMessage = null;
    });
  }

  @override
  void fileCryptoClearOutputOnly() {
    fileCryptoCredential.memoryConsent.clearWorkspace();
    fileCryptoCancelPublicShare();
    fileCryptoShareResult = null;
    fileCryptoWipeBytes(fileCryptoOutputBytes);
    unawaited(deleteFileCryptoTemporaryOutput(fileCryptoOutputPath));
    fileCryptoOutputKind = null;
    fileCryptoOutputBytes = null;
    fileCryptoOutputPath = null;
    fileCryptoOutputLength = null;
    fileCryptoOutputSha256 = null;
    fileCryptoOutputName = null;
    fileCryptoOutputUsesPrivacyExport = false;
    fileCryptoSavedPath = null;
  }

  @override
  void fileCryptoClearAll() {
    fileCryptoInvalidateFileCryptoOperation();
    setState(() {
      fileCryptoWipeAndClearSensitiveState();
      fileCryptoError = null;
      fileCryptoStatusMessage = null;
    });
  }

  @override
  void fileCryptoWipeAndClearSensitiveState() {
    fileCryptoCancelPublicSourceLoad();
    fileCryptoClearOutputOnly();
    fileCryptoCredentialInput.clear();
    fileCryptoRecipientKeyCredentialInput.clear();
    fileCryptoWipeBytes(fileCryptoSourceBytes);
    if (fileCryptoSourceOwnsTemporaryPath) {
      unawaited(deleteFileCryptoTemporaryOutput(fileCryptoSourcePath));
    }
    fileCryptoSourceName = null;
    fileCryptoSourcePath = null;
    fileCryptoSourceOwnsTemporaryPath = false;
    fileCryptoSourceLength = null;
    fileCryptoSourceBytes = null;
    fileCryptoPublicSourceUrlController.clear();
    fileCryptoPublicSourceSha256Controller.clear();
    fileCryptoPublicSourceProgress = null;
    fileCryptoWipeCombinedKeyFile();
    fileCryptoCombinedKeyFile = null;
    fileCryptoCredentialMode = FileCryptoCredentialMode.passphrase;
    fileCryptoRecipientKey = null;
    fileCryptoManagedKeyRevision += 1;
    fileCryptoFailedAttempts = 0;
    fileCryptoSuccessfulDecrypts = 0;
  }

  @override
  void fileCryptoWipeCombinedKeyFile() {
    fileCryptoWipeBytes(fileCryptoCombinedKeyFile?.bytes);
  }

  @override
  bool fileCryptoIsOperationCurrent(int operationEpoch) {
    return mounted && fileCryptoOperationEpoch.accepts(operationEpoch);
  }

  @override
  void fileCryptoCancelActiveFileAdmission() {
    fileCryptoActiveFileAdmissionCancellation?.cancel();
    fileCryptoActiveFileAdmissionCancellation = null;
    final webReader = fileCryptoActiveWebSourceReader;
    fileCryptoActiveWebSourceReader = null;
    if (webReader != null) {
      webReader.requestCancellation();
    }
  }

  @override
  void fileCryptoInvalidateFileCryptoOperation({bool resetPicker = true}) {
    if (resetPicker) {
      fileCryptoPickerCoordinator.reset();
    }
    fileCryptoCancelActiveFileAdmission();
    fileCryptoCancelPublicSourceLoad();
    fileCryptoCancelPublicShare();
    fileCryptoOperationEpoch.invalidate();
  }

  @override
  void fileCryptoClearSensitiveStateForBoundary() {
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    fileCryptoInvalidateFileCryptoOperation(resetPicker: false);
    fileCryptoWipeAndClearSensitiveState();
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    setState(() {
      fileCryptoBusy = false;
      fileCryptoError = null;
      fileCryptoStatusMessage = null;
    });
  }

  @override
  void fileCryptoClearSensitiveInputsForExternalSave() {
    if (mounted) RetainedToolCleanup.discardEditorHistory(context);
    fileCryptoInvalidateFileCryptoOperation(resetPicker: false);
    fileCryptoCredentialInput.clear();
    fileCryptoRecipientKeyCredentialInput.clear();
    fileCryptoWipeBytes(fileCryptoSourceBytes);
    if (fileCryptoSourceOwnsTemporaryPath) {
      unawaited(deleteFileCryptoTemporaryOutput(fileCryptoSourcePath));
    }
    fileCryptoSourceName = null;
    fileCryptoSourcePath = null;
    fileCryptoSourceOwnsTemporaryPath = false;
    fileCryptoSourceLength = null;
    fileCryptoSourceBytes = null;
    fileCryptoPublicSourceUrlController.clear();
    fileCryptoPublicSourceSha256Controller.clear();
    fileCryptoPublicSourceProgress = null;
    fileCryptoWipeBytes(fileCryptoOutputBytes);
    if (fileCryptoOutputPath == null) fileCryptoOutputKind = null;
    fileCryptoOutputBytes = null;
    fileCryptoShareResult = null;
    fileCryptoSavedPath = null;
    fileCryptoWipeCombinedKeyFile();
    fileCryptoCombinedKeyFile = null;
    fileCryptoRecipientKey = null;
    fileCryptoManagedKeyRevision += 1;
    fileCryptoFailedAttempts = 0;
    fileCryptoSuccessfulDecrypts = 0;
    FocusManager.instance.primaryFocus?.unfocus();
    if (!mounted) {
      return;
    }
    setState(() {
      fileCryptoBusy = false;
      fileCryptoError = null;
      fileCryptoStatusMessage = null;
    });
  }

  @override
  void fileCryptoWipeBytes(Uint8List? bytes) {
    if (bytes == null) {
      return;
    }
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = 0;
    }
  }

  @override
  int get fileCryptoMaxErrorCount {
    final parsed = int.tryParse(fileCryptoMaxErrorsController.text.trim()) ?? 0;
    return parsed.clamp(0, 99);
  }

  @override
  int get fileCryptoMaxDecryptCount {
    final parsed =
        int.tryParse(fileCryptoMaxDecryptsController.text.trim()) ?? 0;
    return parsed.clamp(0, 999);
  }

  @override
  String fileCryptoEncryptedOutputName({required bool privacyExport}) {
    if (privacyExport) {
      return ToolboxCryptoPrivateExport.generateEncryptedFileName();
    }
    final source = fileCryptoSourceName?.trim();
    if (source == null || source.isEmpty) {
      return 'cipher_vault_encrypted.vsc';
    }
    final safeSource = sanitizeCryptoFallbackFileName(source);
    final base = path.basenameWithoutExtension(safeSource).trim();
    final outputName = '${base.isEmpty ? 'cipher_vault_encrypted' : base}.vsc';
    return sanitizeCryptoFallbackFileName(outputName);
  }

  @override
  String fileCryptoDecryptedOutputName() {
    final source = fileCryptoSourceName?.trim();
    if (source == null || source.isEmpty) {
      return 'cipher_vault_decrypted.bin';
    }
    final safeSource = sanitizeCryptoFallbackFileName(source);
    final base = path.basenameWithoutExtension(safeSource).trim();
    final outputName = '${base.isEmpty ? 'cipher_vault_decrypted' : base}.bin';
    return sanitizeCryptoFallbackFileName(outputName);
  }

  @override
  String fileCryptoExtensionForFileName(String fileName) {
    return cryptoExtensionForUntrustedFileName(fileName);
  }

  @override
  String fileCryptoFriendlyCryptoError(Object error) {
    if (error is CryptoNativeException && error.isMemoryLockUnavailable) {
      return cryptoToolText(
        context,
        'toolbox.crypto.secure_input.error.memory_protection',
      );
    }
    if (error is FormatException || error == DocumentSourceFailure.wrongType) {
      return cryptoToolText(
        context,
        'toolbox.crypto.file.error.invalid_envelope',
      );
    }
    if (error is DocumentSourceFailure) {
      return cryptoToolText(context, documentSourceFailureTextKey(error));
    }
    if (error is ToolboxSecurityWorkResourceLimitException) {
      return cryptoToolText(context, 'toolbox.crypto.otp.auth_error_resource');
    }
    if (error is ToolboxCryptoResourceException) {
      return cryptoToolText(context, 'toolbox.crypto.file.error_time_budget');
    }
    if (error is ToolboxCryptoAuthenticationException) {
      return cryptoToolText(
        context,
        'toolbox.crypto.file.error.authentication',
      );
    }
    if (error is FileSystemException) {
      return cryptoToolText(context, 'toolbox.crypto.file.error.access');
    }
    if (error is ToolboxCryptoException) {
      final message = error.message.toLowerCase();
      if (message.contains('credential') && message.contains('required') ||
          message.contains('passphrase or key file is required')) {
        return cryptoToolText(
          context,
          'toolbox.crypto.file.error.credential_required',
        );
      }
      if (message.contains('invalid') ||
          message.contains('unsupported') ||
          message.contains('version') ||
          message.contains('header') ||
          message.contains('envelope') ||
          message.contains('truncated')) {
        return cryptoToolText(
          context,
          'toolbox.crypto.file.error.invalid_envelope',
        );
      }
    }
    return cryptoToolText(
      context,
      'toolbox.crypto.error.operation_failed_redacted',
    );
  }

  @override
  String fileCryptoAlgorithmKey(ToolboxCryptoAlgorithm algorithm) {
    return switch (algorithm) {
      ToolboxCryptoAlgorithm.aesGcm => 'toolbox.crypto.algorithm.aes_gcm',
      ToolboxCryptoAlgorithm.xchacha20Poly1305 =>
        'toolbox.crypto.algorithm.xchacha20_poly1305',
      ToolboxCryptoAlgorithm.twofishGcm =>
        'toolbox.crypto.algorithm.twofish_gcm',
      ToolboxCryptoAlgorithm.camelliaGcm =>
        'toolbox.crypto.algorithm.camellia_gcm',
      ToolboxCryptoAlgorithm.serpentGcm =>
        'toolbox.crypto.algorithm.serpent_gcm',
      ToolboxCryptoAlgorithm.kuznyechikGcm =>
        'toolbox.crypto.algorithm.kuznyechik_gcm',
      ToolboxCryptoAlgorithm.aesXchacha20Poly1305 =>
        'toolbox.crypto.algorithm.aes_xchacha20',
      ToolboxCryptoAlgorithm.aesTwofishGcm =>
        'toolbox.crypto.algorithm.aes_twofish',
      ToolboxCryptoAlgorithm.aesCamelliaGcm =>
        'toolbox.crypto.algorithm.aes_camellia',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm =>
        'toolbox.crypto.algorithm.aes_twofish_camellia',
      ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm =>
        'toolbox.crypto.algorithm.aes_serpent_kuznyechik',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm =>
        'toolbox.crypto.algorithm.full_five_cascade',
      ToolboxCryptoAlgorithm.customCascade =>
        'toolbox.crypto.algorithm.custom_cascade',
      ToolboxCryptoAlgorithm.sm4Gcm => 'toolbox.crypto.algorithm.sm4_gcm',
      ToolboxCryptoAlgorithm.aesSm4Gcm => 'toolbox.crypto.algorithm.aes_sm4',
      ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm =>
        'toolbox.crypto.algorithm.sm4_serpent_kuznyechik',
      ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm =>
        'toolbox.crypto.algorithm.full_six_cascade',
      ToolboxCryptoAlgorithm
          .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm =>
        'toolbox.crypto.algorithm.full_seven_cascade',
    };
  }

  @override
  String fileCryptoStrengthKey(ToolboxCryptoStrength strength) {
    return switch (strength) {
      ToolboxCryptoStrength.standard => 'toolbox.crypto.strength.standard',
      ToolboxCryptoStrength.strong => 'toolbox.crypto.strength.strong',
      ToolboxCryptoStrength.extreme => 'toolbox.crypto.strength.extreme',
    };
  }
}
