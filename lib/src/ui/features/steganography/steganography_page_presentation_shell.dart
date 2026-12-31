import '../../shared/secure_memory_consent_coordinator.dart';

import 'dart:async';

import 'package:flutter/material.dart';

import 'steganography_page_base.dart';
import 'steganography_page_dependencies.dart';

mixin SteganographyPagePresentationShell<
  TConfig extends SteganographyPageConfig
>
    on SteganographyPageStateBase<TConfig> {
  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      clearOnRetainedBlur: steganographyClearSensitiveStateForBoundary,
      title: cryptoToolText(
        context,
        'cipher_vault.ui.media_steganography.ae000f7887ea',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.stego.page_subtitle_experimental',
      ),
      bodyOverlay: steganographyBusy || steganographyStegoUploading
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('steganography_busy_overlay'),
              message:
                  steganographyStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SecureMemoryDegradedBanner(
            controller: steganographyCredential.memoryConsent,
            onRevoke: () {
              steganographyCredential.memoryConsent.revoke();
              steganographyClearSensitiveStateForBoundary();
            },
          ),
          steganographyBuildStagePanel(context),
          if (steganographyWorkspace !=
              SteganographyWorkspace.hash) ...<Widget>[
            const SizedBox(height: 12),
            steganographyBuildCryptoAdvancedPanel(),
          ],
          const SizedBox(height: 12),
          if (steganographyWorkspace ==
              SteganographyWorkspace.steganography) ...<Widget>[
            steganographyBuildInputPanel(context),
            const SizedBox(height: 12),
            steganographyBuildActionPanel(context),
          ] else if (steganographyWorkspace ==
              SteganographyWorkspace.file) ...<Widget>[
            steganographyBuildFilePanel(context),
          ] else ...<Widget>[steganographyBuildHashPanel(context)],
          if (steganographyError != null) ...<Widget>[
            const SizedBox(height: 10),
            steganographyBuildMessagePanel(
              context,
              text: steganographyError!,
              icon: Icons.error_outline_rounded,
              color: Theme.of(context).colorScheme.errorContainer,
              foreground: Theme.of(context).colorScheme.onErrorContainer,
            ),
          ],
          if (steganographyStatusMessage != null) ...<Widget>[
            const SizedBox(height: 10),
            steganographyBuildMessagePanel(
              context,
              text: steganographyStatusMessage!,
              icon: Icons.info_outline_rounded,
              color: Theme.of(context).colorScheme.secondaryContainer,
              foreground: Theme.of(context).colorScheme.onSecondaryContainer,
              busy: steganographyBusy || steganographyStegoUploading,
            ),
          ] else if (steganographyBusy) ...<Widget>[
            const SizedBox(height: 10),
            steganographyBuildMessagePanel(
              context,
              text: cryptoToolText(
                context,
                'cipher_vault.ui.working.c85bfe260dff',
              ),
              icon: Icons.sync_rounded,
              color: Theme.of(context).colorScheme.secondaryContainer,
              foreground: Theme.of(context).colorScheme.onSecondaryContainer,
              busy: true,
            ),
          ],
          if (steganographySavedPath != null) ...<Widget>[
            const SizedBox(height: 10),
            steganographyBuildMessagePanel(
              context,
              text: cryptoToolText(
                context,
                'cipher_vault.ui.saved.7b5e2b53bc',
                params: <String, Object?>{'_savedPath': steganographySavedPath},
              ),
              icon: Icons.check_circle_outline_rounded,
              color: Theme.of(context).colorScheme.primaryContainer,
              foreground: Theme.of(context).colorScheme.onPrimaryContainer,
            ),
          ],
          const SizedBox(height: 12),
          if (steganographyWorkspace ==
              SteganographyWorkspace.steganography) ...<Widget>[
            steganographyBuildResultPanel(context),
            if (steganographyShouldShowPreviewPanel) ...<Widget>[
              const SizedBox(height: 12),
              steganographyBuildPreviewPanel(context),
            ],
          ] else if (steganographyWorkspace ==
              SteganographyWorkspace.file) ...<Widget>[
            steganographyBuildFileResultPanel(context),
            if (steganographyShouldShowPreviewPanel) ...<Widget>[
              const SizedBox(height: 12),
              steganographyBuildPreviewPanel(context),
            ],
          ] else ...<Widget>[steganographyBuildHashResultPanel(context)],
          const SizedBox(height: 12),
          steganographyBuildBoundaryPanel(context),
        ],
      ),
    );
  }

  @override
  Widget steganographyBuildCryptoAdvancedPanel() {
    return SteganographyCryptoAdvancedPanel(
      initiallyExpanded: widget.initialAdvancedExpandedForTesting,
      busy: steganographyBusy,
      keyBits: steganographyKeyBits,
      macAlgorithm: steganographyMacAlgorithm,
      signatureMode: steganographySignatureMode,
      managedKeyControls: _steganographyBuildManagedKeyControls(),
      isRevealMode: steganographyIsRevealMode,
      revealHiddenLayer: steganographyRevealHiddenLayer,
      dualLayerEnabled: steganographyDualLayerEnabled,
      locatorAlgorithm: steganographyLocatorAlgorithm,
      locatorStrength: steganographyLocatorStrength,
      carrierProtectionMode: steganographyCarrierProtectionMode,
      embeddingPreference: steganographyEmbeddingPreference,
      exportFingerprintFile: steganographyExportFingerprintFile,
      localStegoVaultEnabled: steganographyLocalStegoVaultEnabled,
      localStegoVaultAvailable: steganographyLocalStegoVaultAvailable,
      onKeyBitsChanged: (value) => setState(() => steganographyKeyBits = value),
      onMacAlgorithmChanged: (value) =>
          setState(() => steganographyMacAlgorithm = value),
      onRevealHiddenLayerChanged: (value) => setState(() {
        steganographyRevealHiddenLayer = value;
        steganographyClearResults();
        steganographyClearFileResults();
      }),
      onDualLayerChanged: steganographySetDualLayerEnabled,
      onLocatorAlgorithmChanged: (value) =>
          setState(() => steganographyLocatorAlgorithm = value),
      onLocatorStrengthChanged: (value) =>
          setState(() => steganographyLocatorStrength = value),
      onCarrierProtectionModeChanged: (value) =>
          setState(() => steganographyCarrierProtectionMode = value),
      onEmbeddingPreferenceChanged: (value) =>
          setState(() => steganographyEmbeddingPreference = value),
      onExportFingerprintFileChanged: (value) =>
          setState(() => steganographyExportFingerprintFile = value),
      onLocalStegoVaultEnabledChanged: (value) =>
          setState(() => steganographyLocalStegoVaultEnabled = value),
      onClearLocalStegoVault: steganographyClearLocalStegoVault,
    );
  }

  Widget _steganographyBuildManagedKeyControls() {
    final revealMode = steganographyIsRevealMode;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        ToolboxManagedAsymmetricKeySelector(
          key: ValueKey<String>(
            'stego-recipient-$revealMode-$steganographyManagedKeyRevision',
          ),
          purpose: revealMode
              ? ToolboxManagedKeyPurpose.recipientPrivate
              : ToolboxManagedKeyPurpose.recipientPublic,
          enabled: !steganographyBusy,
          repository: steganographyManagedKeyRepository,
          showAlgorithmFilter: true,
          onManageKeys: widget.onManageKeys,
          onChanged: _steganographyAdoptRecipientKey,
        ),
        if (revealMode && steganographyRecipientKey != null) ...<Widget>[
          const SizedBox(height: 12),
          _steganographyPrivateKeyNativePrompt(
            controlId: 'stego-recipient-private-native-prompt',
            controller: steganographyRecipientKeyCredentialInput,
            onCapture: _steganographyCaptureRecipientKeyCredential,
          ),
        ],
        const SizedBox(height: 12),
        if (revealMode)
          ToolboxManagedAsymmetricKeySelector(
            key: ValueKey<String>(
              'stego-verification-$steganographyManagedKeyRevision',
            ),
            purpose: ToolboxManagedKeyPurpose.verificationPublic,
            enabled: !steganographyBusy,
            repository: steganographyManagedKeyRepository,
            showAlgorithmFilter: true,
            onManageKeys: widget.onManageKeys,
            onChanged: (selection) {
              if (mounted) {
                setState(() => steganographyVerificationKey = selection);
              }
            },
          )
        else ...<Widget>[
          ToolboxManagedAsymmetricKeySelector(
            key: ValueKey<String>(
              'stego-signing-$steganographyManagedKeyRevision',
            ),
            purpose: ToolboxManagedKeyPurpose.signingPrivate,
            enabled: !steganographyBusy,
            repository: steganographyManagedKeyRepository,
            showAlgorithmFilter: true,
            onManageKeys: widget.onManageKeys,
            onChanged: _steganographyAdoptSigningKey,
          ),
          if (steganographySigningKey != null) ...<Widget>[
            const SizedBox(height: 12),
            _steganographyPrivateKeyNativePrompt(
              controlId: 'stego-signing-private-native-prompt',
              controller: steganographySigningKeyCredentialInput,
              onCapture: _steganographyCaptureSigningKeyCredential,
            ),
          ],
        ],
        const SizedBox(height: 12),
      ],
    );
  }

  Widget _steganographyPrivateKeyNativePrompt({
    required String controlId,
    required NativeCredentialInputController controller,
    required Future<void> Function() onCapture,
  }) {
    return NativeCredentialInputField(
      controlId: controlId,
      controller: controller,
      title: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.private_passphrase_label',
      ),
      helperText: cryptoToolText(context, 'toolbox.crypto.secure_input.helper'),
      inputLabel: cryptoToolText(context, 'toolbox.crypto.secure_input.input'),
      replaceLabel: cryptoToolText(
        context,
        'toolbox.crypto.secure_input.replace',
      ),
      configuredLabel: cryptoToolText(
        context,
        'toolbox.crypto.secure_input.configured',
      ),
      clearTooltip: cryptoToolText(
        context,
        'toolbox.crypto.secure_input.clear',
      ),
      enabled: !steganographyBusy,
      onCapture: onCapture,
    );
  }

  Future<void> _steganographyCaptureRecipientKeyCredential() {
    return _steganographyCapturePrivateKeyCredential(
      steganographyRecipientKeyCredentialInput,
    );
  }

  Future<void> _steganographyCaptureSigningKeyCredential() {
    return _steganographyCapturePrivateKeyCredential(
      steganographySigningKeyCredentialInput,
    );
  }

  Future<void> _steganographyCapturePrivateKeyCredential(
    NativeCredentialInputController controller,
  ) async {
    try {
      final captured = await controller.captureRequiredHandle(
        () => steganographyPrivateKeyCredential.prompt(
          context: context,
          confirmation: false,
        ),
      );
      if (captured && mounted) {
        setState(() {
          steganographyError = null;
          steganographyStatusMessage = null;
        });
      }
    } on Object catch (error) {
      if (mounted) {
        setState(() {
          steganographyError = steganographyFriendlyError(context, error);
          steganographyStatusMessage = null;
        });
      }
    }
  }

  void _steganographyAdoptRecipientKey(
    ToolboxManagedAsymmetricKeySelection? selection,
  ) {
    if (!mounted) {
      return;
    }
    steganographyRecipientKeyCredentialInput.clear();
    setState(() {
      steganographyRecipientKey = selection;
      if (selection != null &&
          !steganographyIsRevealMode &&
          selection.record.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2) {
        steganographyEncryption = ToolboxCryptoAlgorithm.sm4Gcm;
      }
      steganographyClearResults();
      steganographyClearFileResults();
    });
  }

  void _steganographyAdoptSigningKey(
    ToolboxManagedAsymmetricKeySelection? selection,
  ) {
    if (!mounted) {
      return;
    }
    steganographySigningKeyCredentialInput.clear();
    setState(() {
      steganographySigningKey = selection;
      steganographySignatureMode =
          selection?.signatureMode ?? ToolboxCryptoSignatureMode.none;
      if (selection != null &&
          selection.record.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2) {
        steganographyEncryption = ToolboxCryptoAlgorithm.sm4Gcm;
      }
      steganographyClearResults();
      steganographyClearFileResults();
    });
  }

  @override
  Widget steganographyBuildCustomCascadeControls() {
    return SteganographyCustomCascadeControls(
      busy: steganographyBusy,
      cascade: steganographyCascade,
      onChanged: (value) => setState(() => steganographyCascade = value),
    );
  }

  @override
  Future<void> steganographyShowStegoGuide() async {
    await showDialog<void>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(dialogContext, 'toolbox.crypto.stego.guide_title'),
        ),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 480),
          child: SingleChildScrollView(
            child: Text(
              cryptoToolText(dialogContext, 'toolbox.crypto.stego.guide_body'),
            ),
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(),
            child: Text(cryptoToolText(dialogContext, 'close')),
          ),
        ],
      ),
    );
  }

  @override
  Widget steganographyBuildStagePanel(BuildContext context) {
    final mediaLabel = steganographyMediaLabel(context, steganographyMediaKind);
    final modeLabel = switch (steganographyWorkspace) {
      SteganographyWorkspace.steganography =>
        steganographyMode == SteganographyMode.embed
            ? cryptoToolText(
                context,
                'cipher_vault.ui.embed_secret.d269b139d092',
              )
            : cryptoToolText(
                context,
                'cipher_vault.ui.reveal_message.8ac6fa6d6d32',
              ),
      SteganographyWorkspace.file =>
        steganographyFileMode == SteganographyFileMode.encrypt
            ? cryptoToolText(context, 'cipher_vault.ui.embed_file.74e82c21375c')
            : cryptoToolText(
                context,
                'cipher_vault.ui.reveal_file.9b10709f7962',
              ),
      SteganographyWorkspace.hash => cryptoToolText(
        context,
        'cipher_vault.ui.hash_digest.90114149c380',
      ),
    };
    final workspaceLabel = steganographyWorkspaceLabel(
      context,
      steganographyWorkspace,
    );
    return SteganographyStagePanel(
      workspace: steganographyWorkspace,
      mode: steganographyMode,
      fileMode: steganographyFileMode,
      mediaKind: steganographyMediaKind,
      hashAlgorithm: steganographyHashAlgorithm,
      encryption: steganographyEncryption,
      strength: steganographyStrength,
      busy: steganographyBusy,
      isRevealMode: steganographyIsRevealMode,
      workspaceLabel: workspaceLabel,
      modeLabel: modeLabel,
      mediaLabel: mediaLabel,
      algorithmSafetyNotice: steganographyBuildAlgorithmSafetyNotice(context),
      customCascadeControls: steganographyBuildCustomCascadeControls(),
      onShowGuide: steganographyShowStegoGuide,
      onWorkspaceChanged: steganographySetWorkspace,
      onModeChanged: steganographySetStegoMode,
      onFileModeChanged: steganographySetFileMode,
      onMediaKindChanged: steganographySetMediaKind,
      onHashAlgorithmChanged: (value) =>
          setState(() => steganographyHashAlgorithm = value),
      onEncryptionChanged: (value) {
        if (steganographyEncryption == value) return;
        setState(() {
          steganographyClearResults();
          steganographyClearFileResults();
          steganographyEncryption = value;
        });
      },
      onStrengthChanged: (value) {
        if (steganographyStrength == value) return;
        setState(() {
          steganographyClearResults();
          steganographyClearFileResults();
          steganographyStrength = value;
        });
      },
    );
  }

  @override
  void steganographySetWorkspace(SteganographyWorkspace value) {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyWorkspace = value;
      steganographyMediaKind = ToolboxSteganographyMediaKind.image;
      steganographyClearSourceAndResult();
      steganographyClearFileInputs();
      steganographyClearSecretInputs();
      steganographySavedPath = null;
      steganographyStatusMessage = null;
      steganographyError = null;
    });
  }

  @override
  void steganographySetStegoMode(SteganographyMode value) {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyMode = value;
      steganographyRevealHiddenLayer = false;
      steganographyMediaKind = ToolboxSteganographyMediaKind.image;
      steganographyClearSourceAndResult();
      steganographyClearFileInputs();
      steganographyClearSecretInputs();
    });
  }

  @override
  void steganographySetFileMode(SteganographyFileMode value) {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyFileMode = value;
      steganographyRevealHiddenLayer = false;
      steganographyMediaKind = ToolboxSteganographyMediaKind.image;
      steganographyClearSourceAndResult();
      steganographyClearFileInputs();
      steganographyClearSecretInputs();
    });
  }

  @override
  void steganographySetMediaKind(ToolboxSteganographyMediaKind value) {
    steganographyResetStegoPickerInteractions();
    setState(() {
      steganographyMediaKind = value;
      steganographyClearSourceAndResult();
    });
  }
}
