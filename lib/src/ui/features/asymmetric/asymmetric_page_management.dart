import 'dart:async';
import 'dart:io';

import 'asymmetric_key_management_dialogs.dart';
import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageManagement<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  ToolboxAsymmetricKeyRecord? get _asymmetricSelectedRecord {
    final fingerprint = asymmetricSelectedManagedFingerprint;
    for (final record in asymmetricManagedKeys) {
      if (record.fingerprint == fingerprint) {
        return record;
      }
    }
    return null;
  }

  @override
  Widget asymmetricBuildManagedKeyPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      key: asymmetricManagedPanelKey,
      title: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.managed_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.managed_subtitle',
      ),
      children: <Widget>[
        _buildManagedKeySelection(context),
        if (_asymmetricSelectedRecord != null) ...<Widget>[
          const SizedBox(height: 12),
          _buildManagedKeyActions(context),
        ],
        const SizedBox(height: 16),
        const Divider(height: 1),
        const SizedBox(height: 16),
        _buildKeyNameField(context),
        const SizedBox(height: 12),
        asymmetricBuildLargeTextField(
          context,
          controller: asymmetricImportKeyController,
          labelKey: 'toolbox.crypto.asymmetric.import_pem_label',
          fieldKey: 'crypto_asymmetric_import_pem_field',
          integritySensitiveInput: true,
        ),
        const SizedBox(height: 12),
        _buildImportActions(context),
      ],
    );
  }

  Widget _buildManagedKeySelection(BuildContext context) {
    if (asymmetricManagedKeys.isEmpty) {
      return CryptoToolPreviewFrame(
        child: Text(
          cryptoToolText(context, 'toolbox.crypto.asymmetric.managed_empty'),
        ),
      );
    }
    final record = _asymmetricSelectedRecord ?? asymmetricManagedKeys.first;
    return AsymmetricManagedKeySummary(
      record: record,
      onSwitch: asymmetricBusy
          ? null
          : () => unawaited(_selectManagedKeyFromDialog()),
    );
  }

  Future<void> _selectManagedKeyFromDialog() async {
    final fingerprint = await showAsymmetricManagedKeyPicker(
      context: context,
      records: asymmetricManagedKeys,
      selectedFingerprint: asymmetricSelectedManagedFingerprint,
    );
    if (!mounted || fingerprint == null) {
      return;
    }
    if (fingerprint == asymmetricSelectedManagedFingerprint) return;
    setState(() {
      asymmetricOperationEpoch.invalidate();
      _applyManagedSelection(fingerprint);
    });
  }

  Widget _buildKeyNameField(BuildContext context) {
    return TextField(
      key: const ValueKey<String>('crypto_asymmetric_key_name_field'),
      controller: asymmetricKeyNameController,
      enabled: !asymmetricBusy,
      maxLength: 80,
      decoration: InputDecoration(
        labelText: cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.new_key_name_label',
        ),
      ),
    );
  }

  Widget _buildImportActions(BuildContext context) {
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        if (!kIsWeb && !Platform.isIOS)
          FilledButton.icon(
            key: const ValueKey<String>('crypto_asymmetric_import_file_button'),
            onPressed: asymmetricBusy
                ? null
                : asymmetricImportManagedKeyFromFile,
            icon: const Icon(Icons.file_open_rounded),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.asymmetric.import_file_button',
              ),
            ),
          ),
        OutlinedButton.icon(
          key: const ValueKey<String>('crypto_asymmetric_import_text_button'),
          onPressed: asymmetricBusy ? null : asymmetricImportManagedKeyFromText,
          icon: const Icon(Icons.content_paste_rounded),
          label: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.asymmetric.import_text_button',
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildManagedKeyActions(BuildContext context) {
    final hasPrivateKey = _asymmetricSelectedRecord!.hasPrivateKey;
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        _managedAction(
          context,
          icon: Icons.login_rounded,
          labelKey: 'toolbox.crypto.asymmetric.load_public_button',
          action: asymmetricLoadManagedPublicKey,
        ),
        if (hasPrivateKey)
          _managedAction(
            context,
            icon: Icons.key_rounded,
            labelKey: 'toolbox.crypto.asymmetric.load_private_button',
            action: asymmetricLoadManagedPrivateKey,
          ),
        _managedAction(
          context,
          icon: Icons.download_rounded,
          labelKey: 'toolbox.crypto.asymmetric.export_public_button',
          action: () => asymmetricExportKey(privateKey: false),
        ),
        if (hasPrivateKey)
          _managedAction(
            context,
            icon: Icons.save_alt_rounded,
            labelKey: 'toolbox.crypto.asymmetric.export_private_button',
            action: () => asymmetricExportKey(privateKey: true),
          ),
        _managedAction(
          context,
          icon: Icons.delete_outline_rounded,
          labelKey: 'toolbox.crypto.asymmetric.remove_button',
          action: asymmetricRemoveManagedKey,
        ),
      ],
    );
  }

  Widget _managedAction(
    BuildContext context, {
    required IconData icon,
    required String labelKey,
    required Future<void> Function() action,
  }) {
    return OutlinedButton.icon(
      onPressed: asymmetricBusy ? null : action,
      icon: Icon(icon),
      label: Text(cryptoToolText(context, labelKey)),
    );
  }

  @override
  Future<bool> asymmetricReloadManagedKeys({
    String? preferredFingerprint,
  }) async {
    final epoch = asymmetricOperationEpoch.capture();
    try {
      final records = await asymmetricKeyRepository.list();
      if (!asymmetricIsOperationCurrent(epoch) || !asymmetricAccessUnlocked) {
        return false;
      }
      if (preferredFingerprint != null &&
          !records.any((item) => item.fingerprint == preferredFingerprint)) {
        throw const ToolboxCryptoException(
          'Managed key is missing from the catalog.',
        );
      }
      _adoptManagedKeys(records, preferredFingerprint: preferredFingerprint);
      return true;
    } catch (error) {
      if (!asymmetricIsOperationCurrent(epoch) || !asymmetricAccessUnlocked) {
        return false;
      }
      asymmetricSetError(
        'toolbox.crypto.asymmetric.management_failed',
        error,
        operationEpoch: epoch,
      );
      return false;
    }
  }

  void _adoptManagedKeys(
    List<ToolboxAsymmetricKeyRecord> records, {
    String? preferredFingerprint,
  }) {
    final current =
        preferredFingerprint ?? asymmetricSelectedManagedFingerprint;
    final selected = records.any((item) => item.fingerprint == current)
        ? current
        : records.firstOrNull?.fingerprint;
    setState(() {
      asymmetricManagedKeys = records;
      if (asymmetricSelectedManagedFingerprint == null &&
          preferredFingerprint == null) {
        // A first list load must not erase manually entered input.
        asymmetricSelectedManagedFingerprint = selected;
      } else {
        _applyManagedSelection(selected);
      }
    });
  }

  void _applyManagedSelection(String? fingerprint) {
    if (asymmetricSelectedManagedFingerprint == fingerprint) return;
    replaceAsymmetricPrivateKeyHandle(null);
    asymmetricPublicKeyController.clear();
    asymmetricKeyPair = null;
    asymmetricSelectedManagedFingerprint = fingerprint;
  }

  ToolboxAsymmetricKeyRecord asymmetricRequireSelectedRecord({
    bool requirePrivate = false,
  }) {
    final record = _asymmetricSelectedRecord;
    if (record == null || (requirePrivate && !record.hasPrivateKey)) {
      throw const ToolboxCryptoException('Select a suitable managed key.');
    }
    return record;
  }

  int asymmetricBeginManagementOperation(String statusKey) {
    final operationEpoch = asymmetricOperationEpoch.begin();
    setState(() {
      asymmetricBusy = true;
      asymmetricError = null;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.$statusKey',
      );
    });
    return operationEpoch;
  }

  @override
  Future<void> asymmetricLoadManagedPublicKey() async {
    final record = asymmetricRequireSelectedRecord();
    final operationEpoch = asymmetricBeginManagementOperation('loading_key');
    try {
      final publicKey = await asymmetricKeyRepository.loadPublicKey(
        record.fingerprint,
      );
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        replaceAsymmetricPrivateKeyHandle(null);
        asymmetricPublicKeyController.text = publicKey;
        _adoptRecordMetadata(record);
        asymmetricStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.load_public_success',
        );
        asymmetricBusy = false;
      });
    } catch (error) {
      asymmetricSetError(
        'toolbox.crypto.asymmetric.management_failed',
        error,
        operationEpoch: operationEpoch,
      );
    }
  }

  @override
  Future<void> asymmetricLoadManagedPrivateKey() async {
    final record = asymmetricRequireSelectedRecord(requirePrivate: true);
    final operationEpoch = asymmetricBeginManagementOperation('loading_key');
    {
      CryptoNativeCredentialHandle? credential;
      CryptoNativeAsymmetricKey? handle;
      try {
        credential = await asymmetricPromptPrivateKeyCredential(
          confirmation: false,
        );
        if (credential == null) {
          if (asymmetricIsOperationCurrent(operationEpoch)) {
            setState(() {
              asymmetricBusy = false;
              asymmetricStatusMessage = null;
            });
          }
          return;
        }
        handle = await asymmetricKeyRepository.loadEncryptedPrivateKeyHandle(
          fingerprint: record.fingerprint,
          passphrase: credential,
        );
        final publicKey = await asymmetricKeyRepository.loadPublicKey(
          record.fingerprint,
        );
        if (!asymmetricIsOperationCurrent(operationEpoch)) {
          handle.dispose();
          handle = null;
          return;
        }
        replaceAsymmetricPrivateKeyHandle(handle);
        handle = null;
        final keyPair = ToolboxCryptoAsymmetricKeyPairResult(
          algorithm: record.algorithm,
          publicKeyText: publicKey,
          publicKeyFingerprint: record.fingerprint,
          bits: record.bits,
          curve: record.curve,
        );
        setState(() {
          asymmetricPublicKeyController.text = publicKey;
          asymmetricKeyPair = keyPair;
          asymmetricPrivateKeyVisible = false;
          _adoptRecordMetadata(record);
          asymmetricStatusMessage = cryptoToolText(
            context,
            'toolbox.crypto.asymmetric.load_private_success',
          );
          asymmetricBusy = false;
        });
      } catch (error) {
        handle?.dispose();
        asymmetricSetError(
          'toolbox.crypto.asymmetric.management_failed',
          error,
          operationEpoch: operationEpoch,
        );
      } finally {
        credential?.dispose();
      }
    }
  }

  void _adoptRecordMetadata(ToolboxAsymmetricKeyRecord record) {
    asymmetricAlgorithm = record.algorithm;
    asymmetricCurve = record.curve ?? asymmetricCurve;
    asymmetricKeyNameController.text = record.displayName;
  }

  @override
  Future<void> asymmetricRemoveManagedKey() async {
    final record = asymmetricRequireSelectedRecord();
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.asymmetric.remove_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.asymmetric.remove_message',
            params: <String, Object?>{'name': record.displayName},
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.asymmetric.cancel_button',
              ),
            ),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.asymmetric.remove_confirm_button',
              ),
            ),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) {
      return;
    }
    final operationEpoch = asymmetricBeginManagementOperation('removing_key');
    try {
      await asymmetricKeyRepository.remove(record.fingerprint);
      final records = await asymmetricKeyRepository.list();
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      _adoptManagedKeys(records);
      setState(() {
        asymmetricStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.remove_success',
        );
        asymmetricBusy = false;
      });
    } catch (error) {
      asymmetricSetError(
        'toolbox.crypto.asymmetric.management_failed',
        error,
        operationEpoch: operationEpoch,
      );
    }
  }
}
