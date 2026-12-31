import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:path/path.dart' as path;

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';
import '../../shared/complex_cascade_notice_coordinator.dart';

// Text write/reveal workflows are kept in one page mixin for shared state.
mixin SteganographyPageTextOperations<TConfig extends SteganographyPageConfig>
    on SteganographyPageStateBase<TConfig> {
  @override
  Future<void> steganographyPreviewTextWrite() async {
    final operationEpoch = steganographyOperationEpoch.begin();
    final source = steganographySourceBytes;
    if (source == null) {
      final sourcePath = steganographySourceFilePath;
      final sourceBytes = steganographySourceFileLength;
      if (sourcePath != null && sourceBytes != null) {
        await steganographyEnsureTextFilePathWriteCapacity(
          sourcePath: sourcePath,
          sourceBytes: sourceBytes,
          operationEpoch: operationEpoch,
        );
      }
      return;
    }
    await steganographyEnsureTextWriteCapacity(
      source: source,
      operationEpoch: operationEpoch,
    );
  }

  @override
  Future<ToolboxSteganographyFileEmbedResult>
  steganographyRunPreparedTextFilePathEmbedPipeline({
    required String sourcePath,
    required int sourceBytes,
    required String targetPath,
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
      return await steganographyPreparedEmbedController.runTextFilePath(
        config: steganographyPreparedEmbedConfig(
          operationEpoch: operationEpoch,
          cancellation: cancellation,
          allowCarrierOverwrite: allowCarrierOverwrite,
          capacityModeConfirmed: capacityModeConfirmed,
          signingPrivateKey: credentials.signingKey,
          hiddenCredential: credentials.hidden,
          coverCredential: credentials.cover,
        ),
        input: SteganographyPreparedTextFilePathEmbedInput(
          sourcePath: sourcePath,
          sourceBytes: sourceBytes,
          targetPath: targetPath,
          capacity: capacity,
          hiddenText: steganographySecretController.text,
          coverText: steganographyCoverSecretController.text,
        ),
      );
    } finally {
      credentials?.dispose();
    }
  }

  @override
  Future<ToolboxSteganographyEmbedResult>
  steganographyRunPreparedTextEmbedPipeline({
    required Uint8List source,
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
      return await steganographyPreparedEmbedController.runText(
        config: steganographyPreparedEmbedConfig(
          operationEpoch: operationEpoch,
          cancellation: cancellation,
          allowCarrierOverwrite: allowCarrierOverwrite,
          capacityModeConfirmed: capacityModeConfirmed,
          signingPrivateKey: credentials.signingKey,
          hiddenCredential: credentials.hidden,
          coverCredential: credentials.cover,
        ),
        input: SteganographyPreparedTextEmbedInput(
          carrier: source,
          capacity: capacity,
          hiddenText: steganographySecretController.text,
          coverText: steganographyCoverSecretController.text,
        ),
      );
    } finally {
      credentials?.dispose();
    }
  }

  @override
  SteganographyPreparedEmbedConfig steganographyPreparedEmbedConfig({
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
    required CryptoNativeAsymmetricKey? signingPrivateKey,
    required CryptoNativeCredentialHandle? hiddenCredential,
    required CryptoNativeCredentialHandle? coverCredential,
  }) {
    return SteganographyPreparedEmbedConfig(
      mediaKind: steganographyMediaKind,
      encryption: steganographyEncryption,
      strength: steganographyStrength,
      locatorStrength: steganographyLocatorStrength,
      locatorAlgorithm: steganographyLocatorAlgorithm,
      carrierProtectionMode: steganographyCarrierProtectionMode,
      cascade: steganographySelectedCascade,
      keyBits: steganographyKeyBits,
      macAlgorithm: steganographyMacAlgorithm,
      signatureMode: steganographySignatureMode,
      recipientPublicKeyText: steganographyRecipientKey?.publicKeyPem,
      signingPrivateKey: signingPrivateKey,
      dualLayer: steganographyDualLayerEnabled,
      hiddenCredential: hiddenCredential,
      coverCredential: coverCredential,
      keyFileBytes: steganographyActiveKeyFileBytes,
      sourceExtension: steganographySourceExtension,
      decodedPixelReservation: steganographyStegoDecodedPixelReservation,
      operationEpoch: operationEpoch,
      cancellation: cancellation,
      allowCarrierOverwrite: allowCarrierOverwrite,
      capacityModeConfirmed: capacityModeConfirmed,
      admissionController: steganographyAdmissionController,
      stageRunner: steganographyScheduleStegoStage,
      ownedCopiesRunner: steganographyWithOwnedStegoWorkerCopies,
    );
  }

  @override
  Future<void> steganographyEmbed() async {
    if (steganographySourceBytes == null &&
        steganographySourceFilePath != null) {
      await _embedTextFileBackedCarrier();
      return;
    }
    final operationEpoch = steganographyOperationEpoch.begin();
    final source = steganographySourceBytes;
    if (source == null) {
      return;
    }
    var shouldAutoSave = false;
    if (!await ComplexCascadeNoticeCoordinator.confirmForAlgorithm(
          context,
          algorithm: steganographyEncryption,
          customCascade: steganographySelectedCascade,
        ) ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final capacity = await steganographyEnsureTextWriteCapacity(
      source: source,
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
    _beginTextFilePathEmbed();
    await Future<void>.delayed(Duration.zero);
    final cancellation = steganographyBeginStegoAdmission();
    try {
      final result = await steganographyRunPreparedTextEmbedPipeline(
        source: source,
        capacity: capacity,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        allowCarrierOverwrite: allowCarrierOverwrite,
        capacityModeConfirmed: capacityModeConfirmed,
      );
      final preview = await _decodeEmbeddedPreview(
        result,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        wipeCryptoBytes(result.bytes);
        preview?.dispose();
        return;
      }
      _adoptMemoryTextEmbedResult(result, preview);
      shouldAutoSave = true;
    } on SteganographyPrivateKeyCredentialDeclined {
      return;
    } catch (error) {
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      _adoptTextFilePathEmbedError(error, operationEpoch);
    } finally {
      steganographyFinishStegoAdmission(cancellation);
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
    if (shouldAutoSave && steganographyIsOperationCurrent(operationEpoch)) {
      await steganographySaveOutput();
    }
  }

  Future<void> _embedTextFileBackedCarrier() async {
    final operationEpoch = steganographyOperationEpoch.begin();
    final sourcePath = steganographySourceFilePath;
    final sourceBytes = steganographySourceFileLength;
    if (sourcePath == null || sourceBytes == null) return;
    if (!await _confirmTextFilePathWrite(operationEpoch)) return;
    final capacity = await steganographyEnsureTextFilePathWriteCapacity(
      sourcePath: sourcePath,
      sourceBytes: sourceBytes,
      operationEpoch: operationEpoch,
    );
    if (capacity == null || !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final capacityConfirmed = await steganographyConfirmCapacityMode(
      capacity,
      operationEpoch: operationEpoch,
    );
    if (!capacityConfirmed ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    final overwrite = await steganographyConfirmCarrierOverwriteOnce();
    if (!overwrite || !steganographyIsOperationCurrent(operationEpoch)) return;
    await _runTextFilePathEmbed(
      sourcePath: sourcePath,
      sourceBytes: sourceBytes,
      capacity: capacity,
      operationEpoch: operationEpoch,
      allowCarrierOverwrite: overwrite,
      capacityModeConfirmed: capacityConfirmed,
    );
  }

  void _adoptMemoryTextEmbedResult(
    ToolboxSteganographyEmbedResult result,
    ui.Image? preview,
  ) {
    final oldPreview = steganographyOutputPreview;
    setState(() {
      steganographyEmbedResult = result;
      steganographyOutputBytes = result.bytes;
      steganographyOutputPreview = preview;
      steganographyStatusMessage = cryptoToolText(
        context,
        'cipher_vault.ui.stego_media_is_ready_export_the_resu.2d6f5c4298f1',
      );
    });
    oldPreview?.dispose();
  }

  Future<bool> _confirmTextFilePathWrite(int operationEpoch) async {
    return await ComplexCascadeNoticeCoordinator.confirmForAlgorithm(
          context,
          algorithm: steganographyEncryption,
          customCascade: steganographySelectedCascade,
        ) &&
        steganographyIsOperationCurrent(operationEpoch);
  }

  Future<void> _runTextFilePathEmbed({
    required String sourcePath,
    required int sourceBytes,
    required ToolboxSteganographyCapacityCheck capacity,
    required int operationEpoch,
    required bool allowCarrierOverwrite,
    required bool capacityModeConfirmed,
  }) async {
    String? targetPath;
    _beginTextFilePathEmbed();
    final cancellation = steganographyBeginStegoAdmission();
    var adopted = false;
    try {
      targetPath = await _newTextStegoTemporaryPath();
      if (!steganographyIsOperationCurrent(operationEpoch)) return;
      final result = await steganographyRunPreparedTextFilePathEmbedPipeline(
        sourcePath: sourcePath,
        sourceBytes: sourceBytes,
        targetPath: targetPath,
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
    } catch (error) {
      _adoptTextFilePathEmbedError(error, operationEpoch);
    } finally {
      steganographyFinishStegoAdmission(cancellation);
      if (!adopted && targetPath != null) {
        await _deleteTextStegoTemporaryPath(targetPath);
      }
      if (steganographyIsOperationCurrent(operationEpoch)) {
        setState(() => steganographyBusy = false);
      }
    }
    if (adopted && steganographyIsOperationCurrent(operationEpoch)) {
      await steganographySaveOutput();
    }
  }

  Future<String> _newTextStegoTemporaryPath() async {
    final directory = await cryptoTemporaryDirectory();
    return path.join(
      directory.path,
      '.cipher-vault-stego-output-${DateTime.now().microsecondsSinceEpoch}.tmp',
    );
  }

  void _beginTextFilePathEmbed() {
    setState(() {
      steganographyClearResults();
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.stego.long_operation_wait',
      );
      steganographyError = null;
    });
  }

  void _adoptTextFilePathEmbedError(Object error, int operationEpoch) {
    if (!steganographyIsOperationCurrent(operationEpoch)) return;
    setState(() {
      steganographyError = cryptoToolText(
        context,
        'cipher_vault.ui.generate_failed.9051755c17',
        params: <String, Object?>{
          'p0': steganographyFriendlyError(context, error),
        },
      );
    });
  }

  Future<void> _deleteTextStegoTemporaryPath(String value) async {
    try {
      await File(value).delete();
    } on Object {
      // App-owned temporary output cleanup is best effort.
    }
  }

  Future<ui.Image?> _decodeEmbeddedPreview(
    ToolboxSteganographyEmbedResult result, {
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) async {
    if (steganographyMediaKind != ToolboxSteganographyMediaKind.image) {
      return null;
    }
    final spec = buildStegoWorkSpec(
      operationId: nextStegoAdmissionOperationId('output-preview'),
      stage: StegoSecurityWorkStage.inspectCarrier,
      inputBytes: 0,
      outputBytes: 0,
      carrierBytes: result.bytes.length,
      decodedPixelBytes: steganographyStegoDecodedPixelReservation,
      keyFileBytes: 0,
      kdfMemoryBytes: 0,
      retainedWebKdfBytes: 0,
    );
    validateStegoPermanentFit(
      steganographyAdmissionController,
      <ToolboxSecurityWorkSpec>[spec],
    );
    return steganographyScheduleStegoStage<ui.Image>(
      spec: spec,
      operationEpoch: operationEpoch,
      cancellation: cancellation,
      disposeCancelledResult: (image) => image.dispose(),
      body: () => steganographyWithBorrowedStegoBuffers(<Uint8List?>[
        result.bytes,
      ], () => steganographyDecodePreview(result.bytes)),
    );
  }
}

mixin SteganographyPageTextRevealOperations<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  int steganographyEstimatedRevealBlockBytes(Uint8List carrierBytes) {
    if (steganographyMediaKind == ToolboxSteganographyMediaKind.image) {
      return math.min(
        ToolboxSteganographyService.maxTailCarrierBytes,
        (ToolboxSteganographyService.maxImagePixels * 3) ~/ 8,
      );
    }
    return math.max(4096, carrierBytes.length ~/ 8);
  }

  @override
  Future<SteganographyPreparedRevealExtraction>
  steganographyRunPreparedRevealExtractionPipeline({
    required Uint8List source,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) async {
    final extraction = await steganographyPreparedRevealController.run(
      config: SteganographyPreparedRevealConfig(
        reportWorkspace: steganographyCredential.memoryConsent.reportWorkspace,
        mediaKind: steganographyMediaKind,
        hiddenLayer: steganographyRevealHiddenLayer,
        keyFileBytes: steganographyActiveKeyFileBytes,
        decodedPixelReservation: steganographyStegoDecodedPixelReservation,
        estimatedBlockBytes: steganographyEstimatedRevealBlockBytes(source),
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        admissionController: steganographyAdmissionController,
        stageRunner: steganographyScheduleStegoStage,
        ownedCopiesRunner: steganographyWithOwnedStegoWorkerCopies,
        confirmLocatorCost: (plan) => steganographyConfirmHighCostRevealLocator(
          plan,
          operationEpoch: operationEpoch,
        ),
        acquireCredential: steganographyAcquireRevealCredential,
        validateCurrent: () => steganographyEnsureStegoAdmissionCurrent(
          operationEpoch,
          cancellation,
        ),
      ),
      source: source,
    );
    if (extraction == null) {
      throw const SteganographyLocatorConfirmationDeclined();
    }
    return extraction;
  }

  @override
  Future<SteganographyPreparedRevealExtraction>
  steganographyRunPreparedFilePathRevealExtractionPipeline({
    required String sourcePath,
    required int sourceBytes,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) async {
    final extraction = await steganographyPreparedRevealController.runFilePath(
      config: SteganographyPreparedRevealConfig(
        reportWorkspace: steganographyCredential.memoryConsent.reportWorkspace,
        mediaKind: steganographyMediaKind,
        hiddenLayer: steganographyRevealHiddenLayer,
        keyFileBytes: steganographyActiveKeyFileBytes,
        decodedPixelReservation: 0,
        estimatedBlockBytes:
            ToolboxSteganographyService.maxDenseMediaPayloadBytes,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
        admissionController: steganographyAdmissionController,
        stageRunner: steganographyScheduleStegoStage,
        ownedCopiesRunner: steganographyWithOwnedStegoWorkerCopies,
        confirmLocatorCost: (plan) => steganographyConfirmHighCostRevealLocator(
          plan,
          operationEpoch: operationEpoch,
        ),
        acquireCredential: steganographyAcquireRevealCredential,
        validateCurrent: () => steganographyEnsureStegoAdmissionCurrent(
          operationEpoch,
          cancellation,
        ),
      ),
      sourcePath: sourcePath,
      sourceBytes: sourceBytes,
    );
    if (extraction == null) {
      throw const SteganographyLocatorConfirmationDeclined();
    }
    return extraction;
  }

  @override
  Future<ToolboxSteganographyRevealResult>
  steganographyRunPreparedTextRevealPipeline({
    required Uint8List source,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) {
    return _decryptPreparedTextExtraction(
      operationEpoch: operationEpoch,
      cancellation: cancellation,
      load: () => steganographyRunPreparedRevealExtractionPipeline(
        source: source,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      ),
    );
  }

  Future<ToolboxSteganographyRevealResult>
  _runPreparedTextFilePathRevealPipeline({
    required String sourcePath,
    required int sourceBytes,
    required int operationEpoch,
    required ToolboxSecurityWorkCancellationToken cancellation,
  }) {
    return _decryptPreparedTextExtraction(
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

  Future<ToolboxSteganographyRevealResult> _decryptPreparedTextExtraction({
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
      final result = await steganographyPreparedDecryptController.decryptText(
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
  SteganographyPreparedDecryptConfig steganographyPreparedDecryptConfig(
    int operationEpoch,
    ToolboxSecurityWorkCancellationToken cancellation,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  ) {
    return SteganographyPreparedDecryptConfig(
      keyFileBytes: steganographyActiveKeyFileBytes,
      recipientPrivateKey: recipientPrivateKey,
      verificationPublicKeyText: steganographyVerificationKey?.publicKeyPem,
      operationEpoch: operationEpoch,
      cancellation: cancellation,
      admissionController: steganographyAdmissionController,
      stageRunner: steganographyScheduleStegoStage,
      ownedCopiesRunner: steganographyWithOwnedStegoWorkerCopies,
      confirmPayloadCost: (kdf) => steganographyConfirmAndProtectPayloadKdf(
        kdf,
        operationEpoch: operationEpoch,
      ),
      validateCurrent: () => steganographyEnsureStegoAdmissionCurrent(
        operationEpoch,
        cancellation,
      ),
    );
  }

  @override
  Future<void> steganographyReveal() async {
    if (steganographySourceBytes == null &&
        steganographySourceFilePath != null) {
      await _revealTextFileBackedCarrier();
      return;
    }
    final operationEpoch = steganographyOperationEpoch.begin();
    final source = steganographySourceBytes;
    if (source == null) {
      return;
    }
    String? revealedText;
    if (!await steganographyEnsureDecodeUnlocked()) {
      return;
    }
    if (!await steganographyVerifyExpectedFingerprint(
          source,
          operationEpoch: operationEpoch,
        ) ||
        !steganographyIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.stego.long_operation_wait',
      );
      steganographyError = null;
      steganographyClearResults();
    });
    await Future<void>.delayed(Duration.zero);
    final cancellation = steganographyBeginStegoAdmission();
    try {
      final result = await steganographyRunPreparedTextRevealPipeline(
        source: source,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        steganographyRevealResult = result;
        steganographyStatusMessage = cryptoToolText(
          context,
          'cipher_vault.ui.text_has_been_revealed_copy_the_data.5964183b7429',
        );
      });
      await steganographyRegisterDecodeSuccess(source);
      revealedText = result.text;
    } on SteganographyLocatorConfirmationDeclined {
      return;
    } on SteganographyPayloadKdfConfirmationDeclined {
      return;
    } on SteganographyPrivateKeyCredentialDeclined {
      return;
    } catch (error) {
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      final protectionMessage = await steganographyApplyDecodeFailureProtection(
        error,
        source,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        final extra = protectionMessage == null ? '' : ' $protectionMessage';
        steganographyError = cryptoToolText(
          context,
          'cipher_vault.ui.reveal_failed.b7699c69e6',
          params: <String, Object?>{
            'p0': steganographyGenericDecodeFailureText(context),
            'extra': extra,
          },
        );
      });
    } finally {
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
  }

  Future<void> _revealTextFileBackedCarrier() async {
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
    _beginTextFilePathReveal();
    final cancellation = steganographyBeginStegoAdmission();
    String? revealedText;
    try {
      final result = await _runPreparedTextFilePathRevealPipeline(
        sourcePath: sourcePath,
        sourceBytes: sourceBytes,
        operationEpoch: operationEpoch,
        cancellation: cancellation,
      );
      if (!steganographyIsOperationCurrent(operationEpoch)) return;
      setState(() {
        steganographyRevealResult = result;
        steganographyStatusMessage = cryptoToolText(
          context,
          'cipher_vault.ui.text_has_been_revealed_copy_the_data.5964183b7429',
        );
      });
      await steganographyRegisterDecodeSuccess(null);
      revealedText = result.text;
    } on SteganographyLocatorConfirmationDeclined {
      return;
    } on SteganographyPayloadKdfConfirmationDeclined {
      return;
    } on SteganographyPrivateKeyCredentialDeclined {
      return;
    } catch (error) {
      await _adoptTextFilePathRevealError(error, operationEpoch);
    } finally {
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
  }

  void _beginTextFilePathReveal() {
    setState(() {
      steganographyBusy = true;
      steganographySavedPath = null;
      steganographyStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.stego.long_operation_wait',
      );
      steganographyError = null;
      steganographyClearResults();
    });
  }

  Future<void> _adoptTextFilePathRevealError(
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
        'cipher_vault.ui.reveal_failed.b7699c69e6',
        params: <String, Object?>{
          'p0': steganographyGenericDecodeFailureText(context),
          'extra': extra,
        },
      );
    });
  }
}
