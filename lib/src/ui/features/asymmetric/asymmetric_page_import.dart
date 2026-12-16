import 'dart:io';

import '../../shared/crypto_picker/document_source_access.dart';
import 'asymmetric_key_management_dialogs.dart';
import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageImport<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<void> asymmetricImportManagedKeyFromFile() async {
    final operationEpoch = asymmetricOperationEpoch.begin();
    CryptoPickedPathFile? picked;
    try {
      if (asymmetricNativePromptCoordinator.active != null ||
          asymmetricAccessPromptGuard.isPromptActive) {
        throw const ToolboxCryptoException(
          'Another secure platform interaction is already active.',
        );
      }
      if (!kIsWeb && Platform.isAndroid) {
        picked = await pickWithDocumentAccessRetry(
          context,
          coordinator: asymmetricPickerCoordinator,
          isCurrent: () => asymmetricIsOperationCurrent(operationEpoch),
          pick: () => pickSecurePrivateKeyPathPurposeBound(
            interactionCoordinator: asymmetricPickerCoordinator,
            purpose: 'asymmetric-key-import',
            pickerForTesting: widget.privateKeyPathPickerForTesting,
          ),
        );
      } else if (!kIsWeb && Platform.isIOS) {
        throw const ToolboxCryptoException(
          'A native private-key picker is unavailable on this platform.',
        );
      } else {
        picked = await pickCryptoFilePathPurposeBound(
          interactionCoordinator: asymmetricPickerCoordinator,
          purpose: 'asymmetric-key-import',
          maxBytes: 96 * 1024,
          allowedExtensions: const <String>['pem', 'key'],
          allowProviderMaterialization: false,
          pickerForTesting: widget.openPickerForTesting,
        );
      }
      if (!asymmetricIsOperationCurrent(operationEpoch) || picked == null) {
        return;
      }
      await _importManagedNativePath(picked, operationEpoch);
    } on ToolboxSecurityWorkCancelledException {
      return;
    } catch (error) {
      _presentImportError(error, operationEpoch);
    } finally {
      if (picked != null) await disposeSecurePrivateKeyFile(picked);
    }
  }

  @override
  Future<void> asymmetricImportManagedKeyFromText() async {
    final operationEpoch = asymmetricOperationEpoch.begin();
    try {
      if (asymmetricImportKeyController.text.contains('PRIVATE KEY-----')) {
        throw const ToolboxCryptoException(
          'Private-key text import is disabled; choose a native key file.',
        );
      }
      await _importManagedPem(
        asymmetricImportKeyController.text,
        operationEpoch,
      );
    } catch (error) {
      _presentImportError(error, operationEpoch);
    }
  }

  Future<void> _importManagedNativePath(
    CryptoPickedPathFile picked,
    int operationEpoch,
  ) async {
    CryptoNativeCredentialHandle? credential;
    CryptoNativeAsymmetricKey? key;
    try {
      try {
        key = CryptoNative.parseAsymmetricKeyFile(path: picked.path);
      } on CryptoNativeException catch (error) {
        if (!error.isAuthenticationFailure) {
          rethrow;
        }
        credential = await asymmetricPromptPrivateKeyCredential(
          confirmation: false,
        );
        if (credential == null ||
            !asymmetricIsOperationCurrent(operationEpoch)) {
          return;
        }
        key = CryptoNative.parseAsymmetricKeyFile(
          path: picked.path,
          passphrase: credential,
        );
      }
      final info = key.info;
      if (info.isPrivate && credential == null) {
        credential = await asymmetricPromptPrivateKeyCredential(
          confirmation: true,
          creating: true,
        );
        if (credential == null ||
            !asymmetricIsOperationCurrent(operationEpoch)) {
          return;
        }
      }
      var input = _ManagedKeyImportInput(
        displayName: asymmetricKeyNameController.text,
      );
      if (input.displayName.trim().isEmpty) {
        throw const ToolboxCryptoException('Managed key name is required.');
      }
      _setImportBusy();
      while (asymmetricIsOperationCurrent(operationEpoch)) {
        try {
          final record = info.isPrivate
              ? await asymmetricKeyRepository.importPrivateKeyHandle(
                  displayName: input.displayName,
                  privateKey: key,
                  repositoryPassphrase: credential!,
                )
              : await _importManagedNativePublicKey(
                  displayName: input.displayName,
                  key: key,
                );
          if (!asymmetricIsOperationCurrent(operationEpoch)) {
            return;
          }
          await asymmetricReloadManagedKeys(
            preferredFingerprint: record.fingerprint,
          );
          if (asymmetricIsOperationCurrent(operationEpoch)) {
            _finishImportedKey(record);
          }
          return;
        } on ToolboxAsymmetricKeyRepositoryException catch (error) {
          if (error.code !=
              ToolboxAsymmetricKeyRepositoryErrorCode.nameConflict) {
            rethrow;
          }
          if (!asymmetricIsOperationCurrent(operationEpoch)) return;
          await asymmetricReloadManagedKeys();
          if (!mounted || !asymmetricIsOperationCurrent(operationEpoch)) {
            return;
          }
          final resolution = await showAsymmetricKeyConflictResolutionDialog(
            context: context,
            records: asymmetricManagedKeys,
            conflictingName: input.displayName,
          );
          if (!asymmetricIsOperationCurrent(operationEpoch)) return;
          if (resolution == null) {
            setState(() => asymmetricBusy = false);
            return;
          }
          _adoptResolvedInput(resolution);
          input = _ManagedKeyImportInput(displayName: resolution.displayName);
        }
      }
    } finally {
      key?.dispose();
      credential?.dispose();
    }
  }

  Future<ToolboxAsymmetricKeyRecord> _importManagedNativePublicKey({
    required String displayName,
    required CryptoNativeAsymmetricKey key,
  }) {
    final publicBytes = key.exportPublicKeyPem();
    try {
      return asymmetricKeyRepository.importPublicKey(
        displayName: displayName,
        publicKeyPem: utf8.decode(publicBytes, allowMalformed: false),
      );
    } finally {
      wipeCryptoBytes(publicBytes);
    }
  }

  Future<void> _importManagedPem(String pem, int operationEpoch) async {
    var input = _ManagedKeyImportInput(
      displayName: asymmetricKeyNameController.text,
    );
    if (input.displayName.trim().isEmpty || pem.trim().isEmpty) {
      throw const ToolboxCryptoException('Key name and PEM text are required.');
    }
    ToolboxCryptoService.validateAsymmetricJsonResource(pem);
    if (pem.contains('PRIVATE KEY-----')) {
      throw const ToolboxCryptoException(
        'Private-key text import is disabled; choose a native key file.',
      );
    }
    final info = asymmetricCryptoService.inspectAsymmetricKey(pem);
    final existing = _findByFingerprint(info.publicKeyFingerprint);
    if (existing != null) {
      await _selectExistingKey(existing, operationEpoch: operationEpoch);
      return;
    }
    input = await _resolveVisibleNameConflict(input, operationEpoch);
    if (!asymmetricIsOperationCurrent(operationEpoch) || input.cancelled) {
      return;
    }
    _setImportBusy();
    final record = await _persistImportedPublicPem(
      pem: pem,
      fingerprint: info.publicKeyFingerprint,
      initialInput: input,
      operationEpoch: operationEpoch,
    );
    if (record == null || !asymmetricIsOperationCurrent(operationEpoch)) {
      return;
    }
    await asymmetricReloadManagedKeys(preferredFingerprint: record.fingerprint);
    if (!asymmetricIsOperationCurrent(operationEpoch)) {
      return;
    }
    _finishImportedKey(record);
  }

  Future<_ManagedKeyImportInput> _resolveVisibleNameConflict(
    _ManagedKeyImportInput input,
    int operationEpoch,
  ) async {
    if (!ToolboxAsymmetricKeyNamePolicy.conflicts(
      asymmetricManagedKeys,
      input.displayName,
    )) {
      return input;
    }
    final resolution = await showAsymmetricKeyConflictResolutionDialog(
      context: context,
      records: asymmetricManagedKeys,
      conflictingName: input.displayName,
    );
    if (resolution == null || !asymmetricIsOperationCurrent(operationEpoch)) {
      return input.asCancelled();
    }
    _adoptResolvedInput(resolution);
    return _ManagedKeyImportInput(displayName: resolution.displayName);
  }

  Future<ToolboxAsymmetricKeyRecord?> _persistImportedPublicPem({
    required String pem,
    required String fingerprint,
    required _ManagedKeyImportInput initialInput,
    required int operationEpoch,
  }) async {
    var input = initialInput;
    while (asymmetricIsOperationCurrent(operationEpoch)) {
      try {
        return await asymmetricKeyRepository.importPublicKey(
          displayName: input.displayName,
          publicKeyPem: pem,
        );
      } on ToolboxAsymmetricKeyRepositoryException catch (error) {
        if (error.code !=
            ToolboxAsymmetricKeyRepositoryErrorCode.nameConflict) {
          rethrow;
        }
        if (!asymmetricIsOperationCurrent(operationEpoch)) return null;
        await asymmetricReloadManagedKeys();
        if (!mounted || !asymmetricIsOperationCurrent(operationEpoch)) {
          return null;
        }
        final existing = _findByFingerprint(fingerprint);
        if (existing != null) {
          return existing;
        }
        final resolution = await showAsymmetricKeyConflictResolutionDialog(
          context: context,
          records: asymmetricManagedKeys,
          conflictingName: input.displayName,
        );
        if (!asymmetricIsOperationCurrent(operationEpoch)) return null;
        if (resolution == null) {
          setState(() => asymmetricBusy = false);
          return null;
        }
        _adoptResolvedInput(resolution);
        input = _ManagedKeyImportInput(displayName: resolution.displayName);
      }
    }
    return null;
  }

  ToolboxAsymmetricKeyRecord? _findByFingerprint(String fingerprint) {
    return asymmetricManagedKeys
        .where((record) => record.fingerprint == fingerprint)
        .firstOrNull;
  }

  Future<void> _selectExistingKey(
    ToolboxAsymmetricKeyRecord record, {
    required int operationEpoch,
  }) async {
    await asymmetricReloadManagedKeys(preferredFingerprint: record.fingerprint);
    if (!asymmetricIsOperationCurrent(operationEpoch)) {
      return;
    }
    setState(() {
      asymmetricAlgorithm = record.algorithm;
      asymmetricCurve = record.curve ?? asymmetricCurve;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.already_managed',
        params: <String, Object?>{'name': record.displayName},
      );
      asymmetricError = null;
      asymmetricBusy = false;
    });
  }

  void _setImportBusy() {
    setState(() {
      asymmetricBusy = true;
      asymmetricError = null;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.importing',
      );
    });
  }

  void _finishImportedKey(ToolboxAsymmetricKeyRecord record) {
    setState(() {
      asymmetricAlgorithm = record.algorithm;
      asymmetricCurve = record.curve ?? asymmetricCurve;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.import_success',
        params: <String, Object?>{
          'fingerprint': record.fingerprint.substring(0, 16),
        },
      );
      asymmetricBusy = false;
    });
  }

  void _adoptResolvedInput(AsymmetricKeyConflictResolution resolution) {
    asymmetricKeyNameController.text = resolution.displayName;
  }

  void _presentImportError(Object error, int operationEpoch) {
    asymmetricSetError(
      'toolbox.crypto.asymmetric.management_failed',
      error,
      operationEpoch: operationEpoch,
    );
  }
}

final class _ManagedKeyImportInput {
  const _ManagedKeyImportInput({
    required this.displayName,
    this.cancelled = false,
  });

  final String displayName;
  final bool cancelled;

  _ManagedKeyImportInput withDisplayName(String value) {
    return _ManagedKeyImportInput(displayName: value);
  }

  _ManagedKeyImportInput asCancelled() {
    return _ManagedKeyImportInput(displayName: displayName, cancelled: true);
  }
}
