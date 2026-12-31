import 'package:path/path.dart' as path;

import '../../../app/cipher_vault_settings_controller.dart';
import 'text_steganography_page_base.dart';
import 'text_steganography_page_copy.dart';
import 'text_steganography_page_dependencies.dart';
import '../../../features/text_steganography/infrastructure/text_steganography_native.dart';
import '../../../features/secure_communication/application/secure_communication_exchange.dart';

mixin TextSteganographyPageActions<TConfig extends TextSteganographyPageConfig>
    on TextSteganographyPageStateBase<TConfig> {
  @override
  void textSteganographySetMode(TextSteganographyMode mode) {
    if (textSteganographyUiBusy || textSteganographyState.mode == mode) {
      return;
    }
    textSteganographyOperationEpoch.invalidate();
    textSteganographySetIssue(null);
    textSteganographyController.setMode(mode);
  }

  @override
  void textSteganographySetBucket(TextSteganographyBucket bucket) {
    if (widget.initialPublicIdentity != null &&
        bucket != TextSteganographyBucket.large) {
      return;
    }
    if (textSteganographyUiBusy || textSteganographyState.bucket == bucket) {
      return;
    }
    textSteganographyOperationEpoch.invalidate();
    textSteganographySetIssue(null);
    textSteganographyController.setBucket(bucket);
  }

  @override
  void textSteganographySetProfile(TextSteganographyProfileId profile) {
    if (textSteganographyUiBusy || textSteganographyState.profile == profile) {
      return;
    }
    textSteganographyOperationEpoch.invalidate();
    FocusManager.instance.primaryFocus?.unfocus();
    textSteganographyController.setProfile(profile);
    textSteganographyCarrierTextController.clear();
    setState(() {
      textSteganographyIssue = null;
      textSteganographySavedName = null;
    });
  }

  @override
  void textSteganographySetCarrierInputMode(
    TextSteganographyCarrierInputMode mode,
  ) {
    if (textSteganographyUiBusy || textSteganographyCarrierInputMode == mode) {
      return;
    }
    FocusManager.instance.primaryFocus?.unfocus();
    setState(() => textSteganographyCarrierInputMode = mode);
  }

  @override
  void textSteganographySetPoolBudget(
    TextSteganographyCarrierPoolBudget budget,
  ) {
    if (textSteganographyUiBusy || textSteganographyPoolBudget == budget) {
      return;
    }
    if (textSteganographyState.hasCarriers) {
      textSteganographyController.clearCarriers();
    }
    setState(() {
      textSteganographyPoolBudget = budget;
      textSteganographySavedName = null;
    });
  }

  @override
  Future<void> textSteganographyPickCarriers() async {
    if (textSteganographyUiBusy) {
      return;
    }
    textSteganographySetIssue(null);
    CryptoPickedPathFile? picked;
    try {
      picked = await pickCryptoFilePathPurposeBound(
        interactionCoordinator: textSteganographyOpenPickerCoordinator,
        purpose: 'text-steganography-carrier-import',
        maxBytes: textSteganographyPoolBudget.maximumSourceBytes,
        allowedExtensions: const <String>['txt'],
        pickerType: FileType.custom,
        pickerForTesting: widget.openPickerForTesting,
        pickerTimeout: widget.openPickerTimeout,
        adoptionTimeout: widget.openPickerAdoptionTimeout,
      );
      if (picked == null ||
          !await textSteganographyOperationEpoch.waitUntilActive() ||
          !mounted) {
        return;
      }
      final epoch = textSteganographyOperationEpoch.begin();
      if (!textSteganographyIsCurrent(epoch)) {
        return;
      }
      await textSteganographyController.importCarriers(
        TextSteganographyCarrierImportRequest(
          path: picked.path,
          displayName: picked.name,
          declaredBytes: picked.length,
          poolBudget: textSteganographyPoolBudget,
        ),
      );
    } on ToolboxSecurityWorkCancelledException {
      return;
    } on Object {
      textSteganographySetIssue(
        TextSteganographyUiIssue.carrierPickerUnavailable,
      );
    } finally {
      await picked?.dispose();
    }
  }

  @override
  Future<void> textSteganographyImportCarrierText() async {
    if (textSteganographyUiBusy) {
      return;
    }
    final epoch = textSteganographyOperationEpoch.begin();
    textSteganographySetIssue(null);
    await textSteganographyController.importCarrierText(
      TextSteganographyCarrierTextImportRequest(
        text: textSteganographyCarrierTextController.text,
        displayName: cryptoToolText(
          context,
          'toolbox.crypto.text_stego.carrier.text_source_name',
        ),
        poolBudget: textSteganographyPoolBudget,
      ),
    );
    if (textSteganographyIsCurrent(epoch)) {
      FocusManager.instance.primaryFocus?.unfocus();
    }
  }

  @override
  Future<void> textSteganographyEncode() async {
    final state = textSteganographyState;
    if (textSteganographyUiBusy ||
        state.mode != TextSteganographyMode.encode ||
        state.admittedCarrierCount == 0) {
      return;
    }
    final epoch = textSteganographyOperationEpoch.begin();
    textSteganographySetIssue(null);
    setState(() => textSteganographyPromptBusy = true);
    CryptoNativeCredentialHandle? promptedPayload;
    TextSteganographyPayloadHandle? payload;
    try {
      final bucket = state.bucket;
      final initialPayload = textSteganographyInitialPayload;
      final result = initialPayload == null
          ? await textSteganographySecrets.promptPayload(_payloadPrompt(bucket))
          : null;
      if (initialPayload != null) {
        promptedPayload = CryptoNative.createDisplayCredential(
          initialPayload,
          maximumUtf8Bytes: textSteganographyState.profile.maximumPayload(
            bucket,
          ),
        );
      }
      if (result != null) promptedPayload = result.credential;
      if (!textSteganographyIsCurrent(epoch)) {
        return;
      }
      if (result?.status == ToolboxSecureSecretStatus.cancelled) {
        return;
      }
      if ((result != null &&
              result.status != ToolboxSecureSecretStatus.accepted) ||
          promptedPayload == null) {
        textSteganographySetIssue(
          TextSteganographyUiIssue.payloadInputUnavailable,
        );
        return;
      }
      payload = NativeTextSteganographyPayloadHandle.adopt(promptedPayload);
      promptedPayload = null;
      setState(() => textSteganographyPromptBusy = false);
      await textSteganographyController.encode(payload);
    } on Object {
      if (textSteganographyIsCurrent(epoch)) {
        textSteganographySetIssue(
          TextSteganographyUiIssue.payloadInputUnavailable,
        );
      }
    } finally {
      payload?.dispose();
      promptedPayload?.dispose();
      if (mounted && textSteganographyIsCurrent(epoch)) {
        setState(() => textSteganographyPromptBusy = false);
      }
    }
  }

  ToolboxSecureSecretPrompt _payloadPrompt(
    TextSteganographyBucket bucket,
  ) => ToolboxSecureSecretPrompt(
    title: cryptoToolText(context, 'toolbox.crypto.text_stego.payload.title'),
    message: cryptoToolText(
      context,
      'toolbox.crypto.text_stego.payload.message',
      params: {'bytes': textSteganographyState.profile.maximumPayload(bucket)},
    ),
    confirmLabel: cryptoToolText(
      context,
      'toolbox.crypto.text_stego.payload.confirm',
    ),
    cancelLabel: MaterialLocalizations.of(context).cancelButtonLabel,
    invalidLabel: cryptoToolText(
      context,
      'toolbox.crypto.text_stego.payload.invalid',
      params: {'bytes': textSteganographyState.profile.maximumPayload(bucket)},
    ),
    maximumUtf8Bytes: textSteganographyState.profile.maximumPayload(bucket),
    kind: SensitiveValueKind.decryptedDetail,
    allowSystemIme: true,
    payloadPasteLabel: CipherVaultSettingsScope.allowsContentPasteOf(context)
        ? MaterialLocalizations.of(context).pasteButtonLabel
        : null,
  );

  @override
  Future<void> textSteganographyDecode() async {
    final state = textSteganographyState;
    if (textSteganographyUiBusy ||
        state.mode != TextSteganographyMode.decode ||
        state.admittedCarrierCount <
            state.profile.minimumCarriersForPayload(0)) {
      return;
    }
    final epoch = textSteganographyOperationEpoch.begin();
    textSteganographySetIssue(null);
    await textSteganographyController.decode();
    if (!textSteganographyIsCurrent(epoch) ||
        !textSteganographyState.decodedPayloadAvailable) {
      return;
    }
    final payload = textSteganographyController.duplicateDecodedPayload();
    try {
      // Fake/alternate adapters are not allowed to release protected payloads.
      if (payload is! NativeTextSteganographyPayloadHandle) return;
      final keys = CryptoNativeTextSteganography.readPublicIdentityKeys(
        payload,
      );
      if (keys == null) return;
      setState(
        () => textSteganographyDecodedIdentity =
            SecureCommunicationPublicIdentity(
              rootPublicKey: keys.sublist(0, 32),
              mlsLeafSignaturePublicKey: keys.sublist(32),
            ),
      );
    } on Object {
      textSteganographySetIssue(TextSteganographyUiIssue.revealUnavailable);
    } finally {
      payload.dispose();
    }
  }

  @override
  Future<void> textSteganographyReveal() async {
    if (textSteganographyUiBusy ||
        !textSteganographyState.decodedPayloadAvailable) {
      return;
    }
    final epoch = textSteganographyOperationEpoch.begin();
    textSteganographySetIssue(null);
    setState(() => textSteganographyPromptBusy = true);
    TextSteganographyPayloadHandle? payload;
    try {
      payload = textSteganographyController.duplicateDecodedPayload();
      final result = await textSteganographySecrets.revealPayload(
        payload,
        ToolboxSecureSecretReveal(
          title: cryptoToolText(
            context,
            'toolbox.crypto.text_stego.reveal.title',
          ),
          dismissLabel: cryptoToolText(
            context,
            'toolbox.crypto.text_stego.reveal.dismiss',
          ),
          maximumDuration: const Duration(seconds: 30),
        ),
      );
      if (textSteganographyIsCurrent(epoch) &&
          result.status != ToolboxSecureSecretActionStatus.completed &&
          result.status != ToolboxSecureSecretActionStatus.cancelled) {
        textSteganographySetIssue(TextSteganographyUiIssue.revealUnavailable);
      }
    } on Object {
      if (textSteganographyIsCurrent(epoch)) {
        textSteganographySetIssue(TextSteganographyUiIssue.revealUnavailable);
      }
    } finally {
      payload?.dispose();
      if (mounted && textSteganographyIsCurrent(epoch)) {
        setState(() => textSteganographyPromptBusy = false);
      }
    }
  }

  @override
  Future<void> textSteganographySave() async {
    final carriers = textSteganographyController.encodedCarriers;
    if (textSteganographyUiBusy || carriers == null) {
      return;
    }
    final epoch = textSteganographyOperationEpoch.begin();
    textSteganographySetIssue(null);
    setState(() {
      textSteganographySaveBusy = true;
      textSteganographySavedName = null;
    });
    try {
      final writer =
          widget.outputWriterForTesting ??
          TextSteganographyFileOutputWriter(
            choosePath: () => _chooseOutputPath(epoch),
          );
      final saved = await writer.save(
        carriers,
        poolBudget: textSteganographyState.poolBudget,
      );
      if (saved != null &&
          textSteganographyIsCurrent(epoch) &&
          identical(carriers, textSteganographyController.encodedCarriers)) {
        setState(() => textSteganographySavedName = path.basename(saved));
      }
    } on Object {
      if (textSteganographyIsCurrent(epoch)) {
        textSteganographySetIssue(TextSteganographyUiIssue.saveFailed);
      }
    } finally {
      if (mounted && textSteganographyIsCurrent(epoch)) {
        setState(() => textSteganographySaveBusy = false);
      }
    }
  }

  Future<String?> _chooseOutputPath(int epoch) async {
    final selection = await pickCryptoSavePathPurposeBound(
      interactionCoordinator: textSteganographySavePickerCoordinator,
      purpose: 'text-steganography-output-save',
      dialogTitle: cryptoToolText(
        context,
        'toolbox.crypto.text_stego.save.dialog_title',
      ),
      fileName: 'text_steganography_encoded.txt',
      extension: 'txt',
      isCurrent: () => textSteganographyIsCurrent(epoch),
      pickerForTesting: widget.savePickerForTesting,
      pickerTimeout: widget.savePickerTimeout,
      adoptionTimeout: widget.savePickerAdoptionTimeout,
    );
    if (!textSteganographyIsCurrent(epoch)) {
      return null;
    }
    return switch (selection.outcome) {
      ToolboxPickerSavePathOutcome.selected => selection.path,
      ToolboxPickerSavePathOutcome.cancelledBeforeCommit => null,
      ToolboxPickerSavePathOutcome.fallbackRequired => uniqueCryptoFallbackPath(
        segments: const <String>['cipher_vault', 'text_steganography'],
        fileName: 'text_steganography_encoded.txt',
        cancellationCheckpoint: () {
          if (!textSteganographyIsCurrent(epoch)) {
            throw const ToolboxSecurityWorkCancelledException();
          }
        },
      ),
    };
  }

  @override
  void textSteganographyCancel() {
    textSteganographyController.cancel();
    final prompt = textSteganographyPromptCoordinator.active;
    if (prompt != null) {
      textSteganographyPromptCoordinator.cancel(prompt);
      textSteganographyOperationEpoch.invalidate();
      if (mounted) {
        setState(() => textSteganographyPromptBusy = false);
      }
    }
  }

  @override
  void textSteganographyClearCarriers() {
    if (textSteganographyUiBusy) {
      return;
    }
    textSteganographyOperationEpoch.invalidate();
    textSteganographyController.clearCarriers();
    setState(() {
      textSteganographyIssue = null;
      textSteganographySavedName = null;
    });
  }

  @override
  void textSteganographySetIssue(TextSteganographyUiIssue? issue) {
    if (!mounted) {
      return;
    }
    setState(() {
      textSteganographyIssue = issue;
      if (issue != null) {
        textSteganographySavedName = null;
      }
    });
  }

  @override
  bool textSteganographyIsCurrent(int epoch) {
    return mounted && textSteganographyOperationEpoch.accepts(epoch);
  }
}
