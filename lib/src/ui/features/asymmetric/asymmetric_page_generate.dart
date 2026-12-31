import 'asymmetric_key_management_dialogs.dart';
import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageGenerate<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<void> asymmetricGenerateKeys() => _runAsymmetricGenerateKeys();

  Future<void> _runAsymmetricGenerateKeys() async {
    final operationEpoch = asymmetricOperationEpoch.begin();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    asymmetricActiveAsymmetricAdmission = cancellationToken;
    _AsymmetricGenerationInput? input;
    CryptoNativeAsymmetricKey? generatedNativeKey;
    var nativeKeyAdopted = false;
    try {
      input = await _prepareGenerationInput();
      final activeInput = input;
      if (activeInput == null ||
          !asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      final testingWorker = widget.generateWorkerForTesting;
      final persistGeneratedResult =
          testingWorker == null ||
          widget.persistGeneratedWorkerResultForTesting;
      _beginGeneration();
      final generated = await asymmetricAdmissionController.schedule(
        spec: buildAsymmetricWorkSpec(
          operationId: nextAsymmetricAdmissionOperationId('generate'),
          messageBytes: 0,
          jsonCharacters: 0,
        ),
        cancellationToken: cancellationToken,
        body: () async {
          if (testingWorker != null) {
            return _AsymmetricGeneratedOutput.native(
              await _readNativeKey(
                await testingWorker(algorithm: activeInput.algorithm),
              ),
            );
          }
          return _AsymmetricGeneratedOutput.native(
            await _generateNativeKey(activeInput),
          );
        },
      );
      generatedNativeKey = generated.nativeKey;
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      var displayedResult = generated.result;
      if (persistGeneratedResult) {
        final persisted = await _persistGeneratedKey(
          output: generated,
          input: activeInput,
        );
        if (persisted == null) {
          return;
        }
        displayedResult = persisted.result;
        final fingerprint = persisted.record.fingerprint;
        final refreshed = await asymmetricReloadManagedKeys(
          preferredFingerprint: fingerprint,
        );
        if (!asymmetricIsOperationCurrent(operationEpoch) ||
            !asymmetricAccessUnlocked) {
          return;
        }
        if (!refreshed ||
            fingerprint != displayedResult.publicKeyFingerprint ||
            asymmetricSelectedManagedFingerprint != fingerprint) {
          _showReloadFailure();
          return;
        }
      }
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      _adoptGeneratedKeyResult(displayedResult, generated.nativeKey);
      nativeKeyAdopted = generated.nativeKey != null;
      if (persistGeneratedResult && asymmetricAccessUnlocked) {
        await _presentGeneratedKeyActions(
          displayedResult.publicKeyFingerprint,
          operationEpoch,
        );
      }
    } catch (error) {
      asymmetricSetError(
        'toolbox.crypto.asymmetric.generate_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (!nativeKeyAdopted) {
        generatedNativeKey?.dispose();
      }
      input?.privateKeyPassphrase?.dispose();
      if (identical(asymmetricActiveAsymmetricAdmission, cancellationToken)) {
        asymmetricActiveAsymmetricAdmission = null;
      }
    }
  }

  void _beginGeneration() {
    setState(() {
      asymmetricBusy = true;
      asymmetricError = null;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.generating',
      );
    });
  }

  void _showReloadFailure() {
    setState(() {
      asymmetricSelectedManagedFingerprint = null;
      asymmetricManagedKeys = const [];
      replaceAsymmetricPrivateKeyHandle(null);
      asymmetricPublicKeyController.clear();
      asymmetricKeyPair = null;
      asymmetricBusy = false;
      asymmetricStatusMessage = null;
      asymmetricError = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.saved_reload_failed',
      );
    });
  }

  void _adoptGeneratedKeyResult(
    ToolboxCryptoAsymmetricKeyPairResult result,
    CryptoNativeAsymmetricKey? nativeKey,
  ) {
    setState(() {
      asymmetricKeyPair = result;
      replaceAsymmetricPrivateKeyHandle(nativeKey);
      asymmetricPrivateKeyVisible = false;
      asymmetricPublicKeyController.text = result.publicKeyText;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.generate_success',
        params: <String, Object?>{'fingerprint': result.publicKeyFingerprint},
      );
      asymmetricBusy = false;
    });
  }

  Future<_NativeGeneratedKey> _generateNativeKey(
    _AsymmetricGenerationInput input,
  ) async {
    final nativeAlgorithm = switch (input.algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
        CryptoNativeAsymmetricAlgorithm.mlDsa65,
      ToolboxCryptoAsymmetricAlgorithm.ec => switch (input.curve!) {
        ToolboxCryptoEcCurve.p256 => CryptoNativeAsymmetricAlgorithm.p256,
        ToolboxCryptoEcCurve.p384 => CryptoNativeAsymmetricAlgorithm.p384,
        ToolboxCryptoEcCurve.p521 => CryptoNativeAsymmetricAlgorithm.p521,
        ToolboxCryptoEcCurve.sm2p256v1 => throw const ToolboxCryptoException(
          'Unsupported ECC key curve.',
        ),
      },
      ToolboxCryptoAsymmetricAlgorithm.sm2 =>
        CryptoNativeAsymmetricAlgorithm.sm2,
    };
    final key = CryptoNative.generateAsymmetricKey(algorithm: nativeAlgorithm);
    return _readNativeKey(key);
  }

  Future<_NativeGeneratedKey> _readNativeKey(
    CryptoNativeAsymmetricKey key,
  ) async {
    try {
      final publicBytes = key.exportPublicKeyPem();
      try {
        final publicText = utf8.decode(publicBytes, allowMalformed: false);
        final fingerprintBytes = key.fingerprint();
        try {
          final fingerprint = fingerprintBytes
              .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
              .join();
          return _NativeGeneratedKey(
            key: key,
            publicKeyText: publicText,
            fingerprint: fingerprint,
          );
        } finally {
          wipeCryptoBytes(fingerprintBytes);
        }
      } finally {
        wipeCryptoBytes(publicBytes);
      }
    } catch (_) {
      key.dispose();
      rethrow;
    }
  }

  Future<_AsymmetricGenerationInput?> _prepareGenerationInput() async {
    final algorithm = asymmetricAlgorithm;
    final curve = algorithm == ToolboxCryptoAsymmetricAlgorithm.ec
        ? asymmetricCurve
        : algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2
        ? ToolboxCryptoEcCurve.sm2p256v1
        : null;
    final spec = switch (algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
        const ToolboxCryptoAsymmetricKeySpec.mlDsa65(),
      ToolboxCryptoAsymmetricAlgorithm.ec => ToolboxCryptoAsymmetricKeySpec.ec(
        curve: curve!,
      ),
      ToolboxCryptoAsymmetricAlgorithm.sm2 =>
        const ToolboxCryptoAsymmetricKeySpec.sm2(),
    };
    spec.validate();
    var name = asymmetricKeyNameController.text;
    if (name.trim().isEmpty) {
      throw const ToolboxCryptoException('Managed key name is required.');
    }
    if (ToolboxAsymmetricKeyNamePolicy.conflicts(asymmetricManagedKeys, name)) {
      final resolution = await showAsymmetricKeyConflictResolutionDialog(
        context: context,
        records: asymmetricManagedKeys,
        conflictingName: name,
      );
      if (resolution == null || !mounted) {
        return null;
      }
      name = resolution.displayName;
      asymmetricKeyNameController.text = name;
    }
    final needsCredential =
        widget.generateWorkerForTesting == null ||
        widget.persistGeneratedWorkerResultForTesting;
    final passphrase = needsCredential
        ? await asymmetricPromptPrivateKeyCredential(
            confirmation: asymmetricConfirmNewCredentials,
            creating: true,
          )
        : null;
    if (needsCredential && passphrase == null) {
      return null;
    }
    return _AsymmetricGenerationInput(
      algorithm: algorithm,
      curve: curve,
      displayName: ToolboxAsymmetricKeyNamePolicy.normalize(name),
      privateKeyPassphrase: passphrase,
    );
  }

  Future<_PersistedGeneratedKey?> _persistGeneratedKey({
    required _AsymmetricGeneratedOutput output,
    required _AsymmetricGenerationInput input,
  }) async {
    var displayName = input.displayName;
    final repositoryPassphrase = input.privateKeyPassphrase;
    if (repositoryPassphrase == null) {
      throw const ToolboxCryptoException(
        'Native private key credential is required.',
      );
    }
    for (;;) {
      final existing = _generatedRecord(output.result.publicKeyFingerprint);
      if (existing != null && existing.hasPrivateKey) {
        return _PersistedGeneratedKey(record: existing, result: output.result);
      }
      if (existing != null) {
        displayName = existing.displayName;
      }
      try {
        final nativeKey = output.nativeKey;
        if (nativeKey == null) {
          throw const ToolboxCryptoException(
            'Native private key handle is required.',
          );
        }
        final record = await asymmetricKeyRepository.importPrivateKeyHandle(
          displayName: displayName,
          privateKey: nativeKey,
          repositoryPassphrase: repositoryPassphrase,
        );
        return _PersistedGeneratedKey(record: record, result: output.result);
      } on ToolboxAsymmetricKeyRepositoryException catch (error) {
        if (error.code !=
            ToolboxAsymmetricKeyRepositoryErrorCode.nameConflict) {
          rethrow;
        }
        await asymmetricReloadManagedKeys();
        if (!mounted) {
          return null;
        }
        final resolution = await showAsymmetricKeyConflictResolutionDialog(
          context: context,
          records: asymmetricManagedKeys,
          conflictingName: displayName,
        );
        if (resolution == null || !mounted) {
          setState(() => asymmetricBusy = false);
          return null;
        }
        displayName = resolution.displayName;
        asymmetricKeyNameController.text = displayName;
      }
    }
  }

  ToolboxAsymmetricKeyRecord? _generatedRecord(String fingerprint) {
    return asymmetricManagedKeys
        .where((record) => record.fingerprint == fingerprint)
        .firstOrNull;
  }

  Future<void> _presentGeneratedKeyActions(
    String fingerprint,
    int epoch,
  ) async {
    if (!mounted) {
      return;
    }
    final action = await showModalBottomSheet<_GeneratedKeyAction>(
      context: context,
      showDragHandle: true,
      useSafeArea: true,
      builder: (sheetContext) => Padding(
        padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(
              cryptoToolText(
                sheetContext,
                'toolbox.crypto.asymmetric.generated_actions_title',
              ),
              style: Theme.of(sheetContext).textTheme.titleMedium
                  ?.copyWith(fontWeight: FontWeight.w800),
            ),
            const SizedBox(height: 4),
            Text(
              cryptoToolText(
                sheetContext,
                'toolbox.crypto.asymmetric.generated_actions_message',
              ),
              style: Theme.of(sheetContext).textTheme.bodySmall,
            ),
            const SizedBox(height: 12),
            ListTile(
              leading: const Icon(Icons.public_rounded),
              title: Text(
                cryptoToolText(
                  sheetContext,
                  'toolbox.crypto.asymmetric.export_public_button',
                ),
              ),
              onTap: () =>
                  Navigator.of(sheetContext)
                      .pop(_GeneratedKeyAction.exportPublic),
            ),
            ListTile(
              leading: const Icon(Icons.key_rounded),
              title: Text(
                cryptoToolText(
                  sheetContext,
                  'toolbox.crypto.asymmetric.export_private_button',
                ),
              ),
              onTap: () =>
                  Navigator.of(sheetContext)
                      .pop(_GeneratedKeyAction.exportPrivate),
            ),
            Align(
              alignment: Alignment.centerRight,
              child: TextButton(
                onPressed: () => Navigator.of(sheetContext).pop(),
                child: Text(
                  cryptoToolText(
                    sheetContext,
                    'toolbox.crypto.asymmetric.generated_actions_done',
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
    if (!asymmetricIsOperationCurrent(epoch) ||
        !asymmetricAccessUnlocked ||
        action == null ||
        asymmetricSelectedManagedFingerprint != fingerprint) {
      return;
    }
    await asymmetricExportKey(
      privateKey: action == _GeneratedKeyAction.exportPrivate,
    );
  }
}

enum _GeneratedKeyAction { exportPublic, exportPrivate }

final class _AsymmetricGenerationInput {
  const _AsymmetricGenerationInput({
    required this.algorithm,
    required this.curve,
    required this.displayName,
    required this.privateKeyPassphrase,
  });
  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final ToolboxCryptoEcCurve? curve;
  final String displayName;
  final CryptoNativeCredentialHandle? privateKeyPassphrase;
}

final class _PersistedGeneratedKey {
  const _PersistedGeneratedKey({required this.record, required this.result});
  final ToolboxAsymmetricKeyRecord record;
  final ToolboxCryptoAsymmetricKeyPairResult result;
}

final class _AsymmetricGeneratedOutput {
  const _AsymmetricGeneratedOutput._({required this.result, this.nativeKey});
  factory _AsymmetricGeneratedOutput.native(_NativeGeneratedKey generated) {
    final info = generated.key.info;
    final algorithm = switch (info.algorithm) {
      CryptoNativeAsymmetricAlgorithm.mlDsa65 =>
        ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
      CryptoNativeAsymmetricAlgorithm.p256 ||
      CryptoNativeAsymmetricAlgorithm.p384 ||
      CryptoNativeAsymmetricAlgorithm.p521 =>
        ToolboxCryptoAsymmetricAlgorithm.ec,
      CryptoNativeAsymmetricAlgorithm.sm2 =>
        ToolboxCryptoAsymmetricAlgorithm.sm2,
    };
    final curve = switch (info.algorithm) {
      CryptoNativeAsymmetricAlgorithm.mlDsa65 => null,
      CryptoNativeAsymmetricAlgorithm.p256 => ToolboxCryptoEcCurve.p256,
      CryptoNativeAsymmetricAlgorithm.p384 => ToolboxCryptoEcCurve.p384,
      CryptoNativeAsymmetricAlgorithm.p521 => ToolboxCryptoEcCurve.p521,
      CryptoNativeAsymmetricAlgorithm.sm2 => ToolboxCryptoEcCurve.sm2p256v1,
    };
    return _AsymmetricGeneratedOutput._(
      result: ToolboxCryptoAsymmetricKeyPairResult(
        algorithm: algorithm,
        publicKeyText: generated.publicKeyText,
        publicKeyFingerprint: generated.fingerprint,
        bits: info.bits,
        curve: curve,
      ),
      nativeKey: generated.key,
    );
  }
  final ToolboxCryptoAsymmetricKeyPairResult result;
  final CryptoNativeAsymmetricKey? nativeKey;
}

final class _NativeGeneratedKey {
  const _NativeGeneratedKey({
    required this.key,
    required this.publicKeyText,
    required this.fingerprint,
  });
  final CryptoNativeAsymmetricKey key;
  final String publicKeyText;
  final String fingerprint;
}
