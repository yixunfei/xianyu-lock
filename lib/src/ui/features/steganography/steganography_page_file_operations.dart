import 'dart:async';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as path;

import '../../../core/encoding/plaintext_utf8.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';
import '../../shared/complex_cascade_notice_coordinator.dart';

mixin SteganographyPageFileOperations<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographyPreviewFileWrite() async {
    final operationEpoch = steganographyOperationEpoch.begin();
    final carrier = steganographySourceBytes;
    final file = steganographyFileBytes;
    final sourcePath = steganographySourceFilePath;
    final sourceBytes = steganographySourceFileLength;
    if (file == null ||
        (carrier == null && (sourcePath == null || sourceBytes == null))) {
      return;
    }
    if (!_hasRequiredSteganographyCoverFile()) {
      return;
    }
    if (carrier != null) {
      await steganographyEnsureFileWriteCapacity(
        carrier: carrier,
        file: file,
        operationEpoch: operationEpoch,
      );
    } else {
      await steganographyEnsureFilePathWriteCapacity(
        sourcePath: sourcePath!,
        sourceBytes: sourceBytes!,
        file: file,
        operationEpoch: operationEpoch,
      );
    }
  }

  bool _hasRequiredSteganographyCoverFile() {
    if (!steganographyDualLayerEnabled ||
        (steganographyCoverFileBytes?.isNotEmpty ?? false)) {
      return true;
    }
    setState(() {
      steganographyError = cryptoToolText(
        context,
        'cipher_vault.ui.pick_a_cover_file_first.2c52c7321183',
      );
    });
    return false;
  }

  @override
  Future<ToolboxSteganographyEmbedResult>
  steganographyRunPreparedFileEmbedPipeline({
    required Uint8List carrier,
    required Uint8List file,
    required ToolboxSteganographyCapacityCheck capacity,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
  }) async {
    SteganographyWriteCredentials? credentials;
    try {
      credentials = await steganographyAcquireWriteCredentials();
      if (credentials == null) {
        throw const SteganographyPrivateKeyCredentialDeclined();
      }
      return await steganographyPreparedEmbedController.runFile(
        config: steganographyPreparedEmbedConfig(
          operationEpoch: operationEpoch,
          cancellation: cancellation,
          allowCarrierOverwrite: allowCarrierOverwrite,
          capacityModeConfirmed: capacityModeConfirmed,
          signingPrivateKey: credentials.signingKey,
          hiddenCredential: credentials.hidden,
          coverCredential: credentials.cover,
        ),
        input: SteganographyPreparedFileEmbedInput(
          carrier: carrier,
          hiddenFile: file,
          coverFile: steganographyCoverFileBytes,
          hiddenFileName: steganographyFileName,
          hiddenMediaType: steganographyFileExtension,
          coverFileName: steganographyCoverFileName,
          coverMediaType: steganographyCoverFileExtension,
          capacity: capacity,
        ),
      );
    } finally {
      credentials?.dispose();
    }
  }

  @override
  Future<ToolboxSteganographyFileEmbedResult>
  steganographyRunPreparedFilePathEmbedPipeline({
    required String sourcePath,
    required int sourceBytes,
    required String targetPath,
    required Uint8List file,
    required ToolboxSteganographyCapacityCheck capacity,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
  }) async {
    SteganographyWriteCredentials? credentials;
    try {
      credentials = await steganographyAcquireWriteCredentials();
      if (credentials == null) {
        throw const SteganographyPrivateKeyCredentialDeclined();
      }
      return await steganographyPreparedEmbedController.runFilePath(
        config: steganographyPreparedEmbedConfig(
          operationEpoch: operationEpoch,
          cancellation: cancellation,
          allowCarrierOverwrite: allowCarrierOverwrite,
          capacityModeConfirmed: capacityModeConfirmed,
          signingPrivateKey: credentials.signingKey,
          hiddenCredential: credentials.hidden,
          coverCredential: credentials.cover,
        ),
        input: SteganographyPreparedFilePathEmbedInput(
          sourcePath: sourcePath,
          sourceBytes: sourceBytes,
          targetPath: targetPath,
          hiddenFile: file,
          coverFile: steganographyCoverFileBytes,
          hiddenFileName: steganographyFileName,
          hiddenMediaType: steganographyFileExtension,
          coverFileName: steganographyCoverFileName,
          coverMediaType: steganographyCoverFileExtension,
          capacity: capacity,
        ),
      );
    } finally {
      credentials?.dispose();
    }
  }

  @override
  Future<void> steganographyEncryptFile() async {
    if (steganographySourceBytes == null &&
        steganographySourceFilePath != null) {
      await _encryptFileBackedCarrier();
      return;
    }
    final operationEpoch = steganographyOperationEpoch.begin();
    final carrier = steganographySourceBytes;
    final file = steganographyFileBytes;
    if (carrier == null || file == null) {
      return;
    }
    var shouldAutoSave = false;
    if (!_hasRequiredSteganographyCoverFile()) {
      return;
    }
    if (!await ComplexCascadeNoticeCoordinator.confirmForAlgorithm(
          context,
          algorithm: steganographyEncryption,
          customCascade: steganographySelectedCascade,
        ) ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final capacity = await steganographyEnsureFileWriteCapacity(
      carrier: carrier,
      file: file,
      operationEpoch: operationEpoch,
    );
    if (capacity == null || !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final capacityModeConfirmed = await steganographyConfirmCapacityMode(
      capacity,
      operationEpoch: operationEpoch,
    );
    if (!capacityModeConfirmed ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final allowCarrierOverwrite =
        await steganographyConfirmCarrierOverwriteOnce();
    if (!allowCarrierOverwrite ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    _beginFileEmbed();
    await Future<void>.delayed(Duration.zero);
    final cancellation = steganographyBeginStegoAdmission();
    try {
      final result = await steganographyRunPreparedFileEmbedPipeline(
        carrier: carrier,
        file: file,
        capacity: capacity,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        allowCarrierOverwrite: allowCarrierOverwrite,
        capacityModeConfirmed: capacityModeConfirmed,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        wipeCryptoBytes(result.bytes);
        return;
      }
      setState(() {
        steganographyFileEmbedResult = result;
        steganographyFileOutputBytes = result.bytes;
        steganographyStatusMessage = cryptoToolText(
          context,
          'cipher_vault.ui.stego_media_is_ready_export_the_resu.2d6f5c4298f1',
        );
      });
      shouldAutoSave = true;
    } on SteganographyPrivateKeyCredentialDeclined {
      return;
    } catch (error, stackTrace) {
      widget.onFileEncryptionErrorForTesting?.call(error, stackTrace);
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      _adoptFileEmbedError(error);
    } finally {
      steganographyFinishStegoAdmission(cancellation);
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
    if (shouldAutoSave && steganographyIsOperationCurrent(operationEpoch)) {
      await steganographySaveFileOutput();
    }
  }

  Future<void> _encryptFileBackedCarrier() async {
    final operationEpoch = steganographyOperationEpoch.begin();
    final sourcePath = steganographySourceFilePath;
    final sourceBytes = steganographySourceFileLength;
    final file = steganographyFileBytes;
    if (sourcePath == null || sourceBytes == null || file == null) return;
    if (!_hasRequiredSteganographyCoverFile()) return;
    if (!await ComplexCascadeNoticeCoordinator.confirmForAlgorithm(
          context,
          algorithm: steganographyEncryption,
          customCascade: steganographySelectedCascade,
        ) ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final capacity = await steganographyEnsureFilePathWriteCapacity(
      sourcePath: sourcePath,
      sourceBytes: sourceBytes,
      file: file,
      operationEpoch: operationEpoch,
    );
    if (capacity == null || !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final capacityModeConfirmed = await steganographyConfirmCapacityMode(
      capacity,
      operationEpoch: operationEpoch,
    );
    if (!capacityModeConfirmed ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final allowCarrierOverwrite =
        await steganographyConfirmCarrierOverwriteOnce();
    if (!allowCarrierOverwrite ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    _beginFileEmbed();
    final cancellation = steganographyBeginStegoAdmission();
    var adopted = false;
    String? targetPath;
    try {
      final temporaryDirectory = await cryptoTemporaryDirectory();
      if (!steganographyIsOperationCurrent(operationEpoch)) return;
      targetPath = path.join(
        temporaryDirectory.path,
        '.cipher-vault-stego-output-${DateTime.now().microsecondsSinceEpoch}.tmp',
      );
      final result = await steganographyRunPreparedFilePathEmbedPipeline(
        sourcePath: sourcePath,
        sourceBytes: sourceBytes,
        targetPath: targetPath,
        file: file,
        capacity: capacity,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        allowCarrierOverwrite: allowCarrierOverwrite,
        capacityModeConfirmed: capacityModeConfirmed,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) return;
      setState(() {
        steganographyFilePathEmbedResult = result;
        steganographyFileOutputPath = result.outputPath;
        steganographyStatusMessage = cryptoToolText(
          context,
          'cipher_vault.ui.stego_media_is_ready_export_the_resu.2d6f5c4298f1',
        );
      });
      adopted = true;
    } on SteganographyPrivateKeyCredentialDeclined {
      return;
    } catch (error, stackTrace) {
      widget.onFileEncryptionErrorForTesting?.call(error, stackTrace);
      if (!steganographyIsOperationCurrent(operationEpoch)) return;
      _adoptFileEmbedError(error);
    } finally {
      steganographyFinishStegoAdmission(cancellation);
      if (!adopted && targetPath != null) {
        await _deleteTemporaryOutput(targetPath);
      }
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
    if (adopted && steganographyIsOperationCurrent(operationEpoch)) {
      await steganographySaveFileOutput();
    }
  }

  Future<void> _deleteTemporaryOutput(String value) async {
    try {
      await File(value).delete();
    } on Object {
      // App-owned temporary output cleanup is best effort.
    }
  }

  void _beginFileEmbed() {
    setState(() {
      steganographyClearFileResults();
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.stego.long_operation_wait',
      );
      steganographyError = null;
    });
  }

  void _adoptFileEmbedError(Object error) {
    setState(() {
      steganographyError = cryptoToolText(
        context,
        'cipher_vault.ui.file_encryption_failed.d42af41ff1',
        params: <String, Object?>{
          'p0': steganographyFriendlyError(context, error),
        },
      );
    });
  }
}

mixin SteganographyPageFileRevealOperations<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<ToolboxSteganographyDecryptedPayload>
  steganographyRunPreparedFileRevealPipeline({
    required Uint8List source,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) {
    return _decryptPreparedFileExtraction(
      operationEpoch: operationEpoch,
      cancellation: cancellation,
      load: () => steganographyRunPreparedRevealExtractionPipeline(
        source: source,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      ),
    );
  }

  Future<ToolboxSteganographyDecryptedPayload>
  _runPreparedFilePathRevealPipeline({
    required String sourcePath,
    required int sourceBytes,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) {
    return _decryptPreparedFileExtraction(
      operationEpoch: operationEpoch,
      cancellation: cancellation,
      load: () => steganographyRunPreparedFilePathRevealExtractionPipeline(
        sourcePath: sourcePath,
        sourceBytes: sourceBytes,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      ),
    );
  }

  Future<ToolboxSteganographyDecryptedPayload> _decryptPreparedFileExtraction({
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required Future<SteganographyPreparedRevealExtraction> Function() load,
  }) async {
    CryptoNativeCredentialHandle? recipientCredential;
    CryptoNativeAsymmetricKey? recipientPrivateKey;
    SteganographyPreparedRevealExtraction? extraction;
    try {
      extraction = await load();
      if (!mounted) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      if (steganographyRecipientKey != null) {
        if (steganographyRecipientKeyCredentialInput.configured) {
          final admitted = await steganographyPrivateKeyCredential
              .ensureMemoryProtection(context: context);
          if (!admitted || !mounted) {
            throw const SteganographyPrivateKeyCredentialDeclined();
          }
          recipientCredential = steganographyRecipientKeyCredentialInput
              .duplicateSelection()
              .credential;
        } else {
          recipientCredential = await steganographyPrivateKeyCredential.prompt(
            context: context,
            confirmation: false,
          );
        }
        if (recipientCredential == null) {
          throw const SteganographyPrivateKeyCredentialDeclined();
        }
      }
      final ownedExtraction = extraction;
      extraction = null;
      if (recipientCredential != null) {
        recipientPrivateKey = await steganographyManagedKeyRepository
            .loadEncryptedPrivateKeyHandle(
              fingerprint: steganographyRecipientKey!.record.fingerprint,
              passphrase: recipientCredential,
            );
      }
      final result = await steganographyPreparedDecryptController.decryptFile(
        config: steganographyPreparedDecryptConfig(
          operationEpoch,
          cancellation,
          recipientPrivateKey,
        ),
        extraction: ownedExtraction,
      );
      if (result == null) {
        throw const SteganographyPayloadKdfConfirmationDeclined();
      }
      return result;
    } finally {
      extraction?.wipe();
      recipientCredential?.dispose();
      recipientPrivateKey?.dispose();
    }
  }

  @override
  Future<void> steganographyDecryptFile() async {
    if (steganographySourceBytes == null &&
        steganographySourceFilePath != null) {
      await _decryptFileBackedCarrier();
      return;
    }
    final operationEpoch = steganographyOperationEpoch.begin();
    final carrier = steganographySourceBytes;
    if (carrier == null) {
      return;
    }
    var shouldAutoSave = false;
    String? revealedText;
    ToolboxSteganographyDecryptedPayload? decrypted;
    if (!await steganographyEnsureDecodeUnlocked()) {
      return;
    }
    if (!await steganographyVerifyExpectedFingerprint(
          carrier,
          operationEpoch: operationEpoch,
        ) ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    _beginFilePathReveal();
    await Future<void>.delayed(Duration.zero);
    final cancellation = steganographyBeginStegoAdmission();
    try {
      decrypted = await steganographyRunPreparedFileRevealPipeline(
        source: carrier,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      final adoption = _adoptDecryptedPayload(decrypted);
      decrypted = null;
      shouldAutoSave = adoption.shouldAutoSave;
      revealedText = adoption.revealedText;
      await steganographyRegisterDecodeSuccess(carrier);
    } on SteganographyLocatorConfirmationDeclined {
      decrypted?.wipe();
      decrypted = null;
      return;
    } on SteganographyPayloadKdfConfirmationDeclined {
      decrypted?.wipe();
      decrypted = null;
      return;
    } on SteganographyPrivateKeyCredentialDeclined {
      decrypted?.wipe();
      decrypted = null;
      return;
    } catch (error) {
      decrypted?.wipe();
      decrypted = null;
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      final protectionMessage = await steganographyApplyDecodeFailureProtection(
        error,
        carrier,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        final extra = protectionMessage == null ? '' : ' $protectionMessage';
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.file_decryption_failed.a153daac72',
          params: <String, Object?>{
            'p0': steganographyGenericDecodeFailureText(context),
            'extra': extra,
          },
        );
      });
    } finally {
      decrypted?.wipe();
      steganographyFinishStegoAdmission(cancellation);
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
    if (revealedText != null &&
        steganographyIsOperationCurrent(operationEpoch)) {
      await steganographyShowRevealedTextDialog(
        revealedText,
        operationEpoch: operationEpoch,
      );
    }
    if (shouldAutoSave && steganographyIsOperationCurrent(operationEpoch)) {
      await steganographySaveFileOutput();
    }
  }

  Future<void> _decryptFileBackedCarrier() async {
    final operationEpoch = steganographyOperationEpoch.begin();
    final sourcePath = steganographySourceFilePath;
    final sourceBytes = steganographySourceFileLength;
    if (sourcePath == null || sourceBytes == null) return;
    if (!await steganographyEnsureDecodeUnlocked()) return;
    if (!await steganographyVerifyExpectedFileFingerprint(
          operationEpoch: operationEpoch,
        ) ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    _beginFilePathReveal();
    final cancellation = steganographyBeginStegoAdmission();
    ToolboxSteganographyDecryptedPayload? decrypted;
    var shouldAutoSave = false;
    String? revealedText;
    try {
      decrypted = await _runPreparedFilePathRevealPipeline(
        sourcePath: sourcePath,
        sourceBytes: sourceBytes,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) return;
      final adoption = _adoptDecryptedPayload(decrypted);
      decrypted = null;
      shouldAutoSave = adoption.shouldAutoSave;
      revealedText = adoption.revealedText;
      await steganographyRegisterDecodeSuccess(null);
    } on SteganographyLocatorConfirmationDeclined {
      return;
    } on SteganographyPayloadKdfConfirmationDeclined {
      return;
    } on SteganographyPrivateKeyCredentialDeclined {
      return;
    } catch (error) {
      await _adoptFilePathRevealError(error, operationEpoch);
    } finally {
      decrypted?.wipe();
      steganographyFinishStegoAdmission(cancellation);
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
    if (revealedText != null &&
        steganographyIsOperationCurrent(operationEpoch)) {
      await steganographyShowRevealedTextDialog(
        revealedText,
        operationEpoch: operationEpoch,
      );
    }
    if (shouldAutoSave && steganographyIsOperationCurrent(operationEpoch)) {
      await steganographySaveFileOutput();
    }
  }

  void _beginFilePathReveal() {
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.stego.long_operation_wait',
      );
      steganographyError = null;
      steganographyClearFileResults();
    });
  }

  Future<void> _adoptFilePathRevealError(
    Object error,
    int operationEpoch,
  ) async {
    if (!steganographyIsOperationCurrent(operationEpoch)) return;
    final protectionMessage = await steganographyApplyDecodeFailureProtection(
      error,
      null,
    );
    if (!steganographyIsOperationCurrent(operationEpoch)) return;
    setState(() {
      final extra = protectionMessage == null ? '' : ' $protectionMessage';
      steganographyError = cryptoToolText(
        context,
        'cipher_vault.ui.file_decryption_failed.a153daac72',
        params: <String, Object?>{
          'p0': steganographyGenericDecodeFailureText(context),
          'extra': extra,
        },
      );
    });
  }

  ({bool shouldAutoSave, String? revealedText}) _adoptDecryptedPayload(
    ToolboxSteganographyDecryptedPayload completed,
  ) {
    switch (completed.payloadKind) {
      case ToolboxSteganographyPayloadKind.file:
        final result = ToolboxSteganographyFileRevealResult(
          bytes: completed.bytes,
          fileName: completed.fileName,
          mediaType: completed.mediaType,
          encryption: completed.encryption,
          strength: completed.strength,
          payloadBytes: completed.payloadBytes,
          carrierDetail: completed.carrierDetail,
        );
        setState(() {
          steganographyFileRevealResult = result;
          steganographyFileOutputBytes = result.bytes;
          steganographyStatusMessage = cryptoToolText(
            context,
            'cipher_vault.ui.the_hidden_file_has_been_revealed_ex.59730d54ffe5',
          );
          final name = result.fileName;
          if (name != null && name.trim().isNotEmpty) {
            steganographyFileName = name;
            steganographyFileExtension = path
                .extension(name)
                .replaceFirst('.', '')
                .trim();
          }
        });
        return (shouldAutoSave: true, revealedText: null);
      case ToolboxSteganographyPayloadKind.text:
        late final String text;
        try {
          text = decodePlaintextUtf8(completed.bytes);
        } on FormatException {
          throw const ToolboxSteganographyException(
            'Payload text is not valid UTF-8.',
            code: ToolboxSteganographyErrorCode.invalidFormat,
          );
        }
        final result = ToolboxSteganographyRevealResult(
          text: text,
          encryption: completed.encryption,
          strength: completed.strength,
          payloadBytes: completed.payloadBytes,
          carrierDetail: completed.carrierDetail,
        );
        completed.wipe();
        setState(() {
          steganographyWorkspace = SteganographyWorkspace.steganography;
          steganographyMode = SteganographyMode.reveal;
          steganographyRevealResult = result;
          steganographyStatusMessage = cryptoToolText(
            context,
            'cipher_vault.ui.text_has_been_revealed_copy_the_data.5964183b7429',
          );
        });
        return (shouldAutoSave: false, revealedText: text);
    }
  }

  @override
  Future<void> steganographyHashFile() async {
    final operationEpoch = steganographyOperationEpoch.begin();
    final source = steganographyFileBytes ?? steganographySourceBytes;
    if (source == null) {
      return;
    }
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = null;
      steganographyError = null;
      steganographyHashResult = null;
    });
    try {
      final result =
          await steganographyRunAdmittedStegoCpuStage<ToolboxCryptoHashResult>(
            action: 'hash-input',
            stage: StegoSecurityWorkStage.hashInput,
            operationEpoch: operationEpoch,
            inputBytes: source.length,
            carrierBytes: 0,
            decodedPixelBytes: 0,
            sources: <Uint8List?>[source],
            worker: (copies) => compute(
              runStegoHashBytes,
              SteganographyHashBytesRequest(
                bytes: copies[0]!,
                algorithm: steganographyHashAlgorithm,
              ),
            ),
          );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() => steganographyHashResult = result);
    } catch (error) {
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.hash_failed.127db70632',
          params: <String, Object?>{
            'p0': steganographyFriendlyError(context, error),
          },
        );
      });
    } finally {
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
  }
}
