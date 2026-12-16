import 'package:flutter/services.dart';

import '../../shared/content_paste_boundary.dart';
import 'shamir_page_base.dart';
import 'shamir_page_dependencies.dart';

// Once a multiline paste has been accepted, never round-trip it through
// Flutter's single-line formatter on the next keystroke. Clear or replace
// while masked, or explicitly reveal to edit individual lines.
final _protectImportedLines = TextInputFormatter.withFunction(
  (old, next) => old.text.contains('\n') && next.text.isNotEmpty ? old : next,
);

mixin ShamirPageInputs<TConfig extends ShamirPageConfig>
    on ShamirPageStateBase<TConfig> {
  @override
  Widget shamirBuildSplitPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.shamir.split_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.shamir.split_subtitle'),
      children: <Widget>[
        _shamirSplitSourceField(context),
        const SizedBox(height: 12),
        ..._shamirSplitSecretFields(context),
        const SizedBox(height: 12),
        _shamirThresholdFields(context),
      ],
    );
  }

  Widget _shamirSplitSourceField(BuildContext context) {
    return CryptoToolSegmentedField<ShamirSplitSource>(
      label: cryptoToolText(context, 'toolbox.crypto.shamir.source_label'),
      value: shamirSplitSource,
      options: const <CryptoToolOption<ShamirSplitSource>>[
        CryptoToolOption<ShamirSplitSource>(
          value: ShamirSplitSource.text,
          labelKey: 'toolbox.crypto.shamir.source_text',
        ),
        CryptoToolOption<ShamirSplitSource>(
          value: ShamirSplitSource.saltedPassword,
          labelKey: 'toolbox.crypto.shamir.source_salted_password',
        ),
      ],
      onChanged: (value) {
        if (shamirBusy) {
          return;
        }
        shamirCancelActiveShamirAdmission();
        shamirOperationToken += 1;
        shamirSplitInputRevision += 1;
        shamirCredentialInput.clear();
        setState(() {
          shamirSplitSource = value;
          shamirResetSplitState();
        });
      },
    );
  }

  List<Widget> _shamirSplitSecretFields(BuildContext context) {
    if (shamirSplitSource == ShamirSplitSource.text) {
      return <Widget>[
        _shamirTextSecretField(context),
        _lineActions(context, shamirSecretController, shares: false),
      ];
    }
    return <Widget>[
      _shamirNativeCredentialInput(context),
      const SizedBox(height: 12),
      _shamirSaltField(context),
      const SizedBox(height: 8),
      Text(
        cryptoToolText(context, 'toolbox.crypto.shamir.salted_definition_note'),
        style: Theme.of(context).textTheme.bodySmall?.copyWith(
          color: Theme.of(context).colorScheme.onSurfaceVariant,
          height: 1.35,
        ),
      ),
    ];
  }

  Widget _lineActions(
    BuildContext context,
    TextEditingController controller, {
    required bool shares,
  }) {
    final changed = shares
        ? shamirHandleRecoverInputChanged
        : shamirHandleSplitInputChanged;
    return ValueListenableBuilder<TextEditingValue>(
      valueListenable: controller,
      builder: (context, value, _) => Wrap(
        crossAxisAlignment: WrapCrossAlignment.center,
        children: [
          if (shares && value.text.isNotEmpty)
            TextButton.icon(
              key: const ValueKey('shamir_add_share'),
              onPressed: shamirBusy || value.text.endsWith('\n')
                  ? null
                  : () {
                      final next = '${value.text}\n';
                      controller.value = TextEditingValue(
                        text: next,
                        selection: TextSelection.collapsed(offset: next.length),
                      );
                      changed(next);
                    },
              icon: const Icon(Icons.add_rounded),
              label: Text(
                cryptoToolText(context, 'toolbox.crypto.shamir.append_share'),
              ),
            ),
          if (value.text.contains('\n')) ...[
            Text(cryptoToolText(context, 'toolbox.crypto.shamir.lines_kept')),
            TextButton(
              onPressed: shamirBusy
                  ? null
                  : () {
                      controller.clear();
                      changed('');
                    },
              child: Text(
                cryptoToolText(context, 'toolbox.crypto.common.clear'),
              ),
            ),
          ],
        ],
      ),
    );
  }

  Widget _shamirTextSecretField(BuildContext context) {
    return ContentPasteBoundary.shamir(
      shares: false,
      maxCharacters: widget.secretUtf8Limit,
      child: TextField(
        key: const ValueKey<String>('crypto_shamir_secret_field'),
        controller: shamirSecretController,
        enabled: !shamirBusy,
        minLines: shamirShowTextSecret ? 4 : 1,
        maxLines: shamirShowTextSecret ? 8 : 1,
        obscureText: !shamirShowTextSecret,
        inputFormatters: shamirShowTextSecret ? null : [_protectImportedLines],
        selectionControls: ContentPasteBoundary.controlsOf(context),
        enableIMEPersonalizedLearning: false,
        contextMenuBuilder: ContentPasteBoundary.menu,
        autocorrect: false,
        enableSuggestions: false,
        smartDashesType: SmartDashesType.disabled,
        smartQuotesType: SmartQuotesType.disabled,
        keyboardType: TextInputType.visiblePassword,
        decoration: InputDecoration(
          labelText: cryptoToolText(
            context,
            'toolbox.crypto.shamir.secret_label',
          ),
          helperText: cryptoToolText(
            context,
            'toolbox.crypto.shamir.secret_helper',
          ),
          suffixIcon: IconButton(
            tooltip: cryptoToolText(
              context,
              shamirShowTextSecret
                  ? 'toolbox.crypto.password_vault.hide_password'
                  : 'toolbox.crypto.password_vault.reveal_password',
            ),
            onPressed: () =>
                setState(() => shamirShowTextSecret = !shamirShowTextSecret),
            icon: Icon(
              shamirShowTextSecret
                  ? Icons.visibility_off_rounded
                  : Icons.visibility_rounded,
            ),
          ),
        ),
        onChanged: shamirHandleSplitInputChanged,
      ),
    );
  }

  Widget _shamirNativeCredentialInput(BuildContext context) {
    return NativeCredentialInputField(
      controlId: 'crypto_shamir_native_credential_notice',
      controller: shamirCredentialInput,
      title: cryptoToolText(
        context,
        'toolbox.crypto.shamir.salted_password_label',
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
      enabled: !shamirBusy,
      onCapture: _captureShamirCredential,
    );
  }

  Future<void> _captureShamirCredential() async {
    try {
      final captured = await shamirCredentialInput.capture(
        () => shamirCredential.prompt(
          context: context,
          argon2MemoryKib: 0,
          confirmation: shamirConfirmNewCredentials,
          allowEmpty: false,
          minimumUnicodeScalars: 1,
          purpose: NativeCryptoCredentialPurpose.secretSharingDefinition,
          warnIfWeak: true,
        ),
      );
      if (captured && mounted) {
        setState(() {
          shamirError = null;
          shamirStatusMessage = null;
        });
      }
    } on Object catch (error) {
      if (mounted) {
        shamirSetError('toolbox.crypto.shamir.split_failed', error);
      }
    }
  }

  Widget _shamirSaltField(BuildContext context) {
    return TextField(
      key: const ValueKey<String>('crypto_shamir_salt_field'),
      controller: shamirSaltController,
      enabled: !shamirBusy,
      enableIMEPersonalizedLearning: false,
      autocorrect: false,
      enableSuggestions: false,
      smartDashesType: SmartDashesType.disabled,
      smartQuotesType: SmartQuotesType.disabled,
      decoration: InputDecoration(
        labelText: cryptoToolText(context, 'toolbox.crypto.shamir.salt_label'),
        helperText: cryptoToolText(
          context,
          'toolbox.crypto.shamir.salt_helper',
        ),
        suffixIcon: IconButton(
          tooltip: cryptoToolText(
            context,
            'toolbox.crypto.shamir.salt_refresh',
          ),
          onPressed: shamirRefreshSalt,
          icon: const Icon(Icons.refresh_rounded),
        ),
      ),
      onChanged: shamirHandleSplitInputChanged,
    );
  }

  Widget _shamirThresholdFields(BuildContext context) {
    return Row(
      children: <Widget>[
        Expanded(
          child: _shamirNumericField(
            context: context,
            keyName: 'crypto_shamir_threshold_field',
            controller: shamirThresholdController,
            labelKey: 'toolbox.crypto.shamir.threshold_label',
            helperKey: 'toolbox.crypto.shamir.threshold_helper',
          ),
        ),
        const SizedBox(width: 10),
        Expanded(
          child: _shamirNumericField(
            context: context,
            keyName: 'crypto_shamir_share_count_field',
            controller: shamirShareCountController,
            labelKey: 'toolbox.crypto.shamir.share_count_label',
            helperKey: 'toolbox.crypto.shamir.share_count_helper',
          ),
        ),
      ],
    );
  }

  Widget _shamirNumericField({
    required BuildContext context,
    required String keyName,
    required TextEditingController controller,
    required String labelKey,
    required String helperKey,
  }) {
    return TextField(
      key: ValueKey<String>(keyName),
      controller: controller,
      enabled: !shamirBusy,
      keyboardType: TextInputType.number,
      enableIMEPersonalizedLearning: false,
      autocorrect: false,
      enableSuggestions: false,
      smartDashesType: SmartDashesType.disabled,
      smartQuotesType: SmartQuotesType.disabled,
      decoration: InputDecoration(
        labelText: cryptoToolText(context, labelKey),
        helperText: cryptoToolText(context, helperKey),
      ),
      onChanged: shamirHandleSplitInputChanged,
    );
  }

  @override
  Widget shamirBuildRecoverPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.shamir.recover_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.shamir.recover_subtitle',
      ),
      children: <Widget>[
        ContentPasteBoundary.shamir(
          shares: true,
          maxCharacters:
              ToolboxCryptoExtraService.maxShamirRecoveryInputCharacters,
          child: TextField(
            key: const ValueKey<String>('crypto_shamir_shares_field'),
            controller: shamirSharesController,
            enabled: !shamirBusy,
            minLines: shamirShowShares ? 7 : 1,
            maxLines: shamirShowShares ? 12 : 1,
            obscureText: !shamirShowShares,
            inputFormatters: shamirShowShares ? null : [_protectImportedLines],
            enableIMEPersonalizedLearning: false,
            selectionControls: ContentPasteBoundary.controlsOf(context),
            contextMenuBuilder: ContentPasteBoundary.menu,
            autocorrect: false,
            enableSuggestions: false,
            smartDashesType: SmartDashesType.disabled,
            smartQuotesType: SmartQuotesType.disabled,
            keyboardType: TextInputType.visiblePassword,
            decoration: InputDecoration(
              labelText: cryptoToolText(
                context,
                'toolbox.crypto.shamir.shares_label',
              ),
              helperText: cryptoToolText(
                context,
                'toolbox.crypto.shamir.shares_helper',
              ),
              suffixIcon: IconButton(
                tooltip: cryptoToolText(
                  context,
                  shamirShowShares
                      ? 'toolbox.crypto.password_vault.hide_password'
                      : 'toolbox.crypto.password_vault.reveal_password',
                ),
                onPressed: () =>
                    setState(() => shamirShowShares = !shamirShowShares),
                icon: Icon(
                  shamirShowShares
                      ? Icons.visibility_off_rounded
                      : Icons.visibility_rounded,
                ),
              ),
            ),
            onChanged: shamirHandleRecoverInputChanged,
          ),
        ),
        _lineActions(context, shamirSharesController, shares: true),
      ],
    );
  }

  @override
  Widget shamirBuildActionButton(BuildContext context) {
    return SizedBox(
      width: double.infinity,
      child: FilledButton.icon(
        key: const ValueKey<String>('crypto_shamir_action_button'),
        onPressed: shamirBusy
            ? null
            : shamirMode == ShamirMode.split
            ? shamirSplit
            : shamirRecover,
        icon: shamirBusy
            ? const SizedBox.square(
                dimension: 20,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            : Icon(
                shamirMode == ShamirMode.split
                    ? Icons.call_split_rounded
                    : Icons.merge_type_rounded,
              ),
        label: Text(
          cryptoToolText(
            context,
            shamirMode == ShamirMode.split
                ? 'toolbox.crypto.shamir.split_button'
                : 'toolbox.crypto.shamir.recover_button',
          ),
        ),
      ),
    );
  }
}
