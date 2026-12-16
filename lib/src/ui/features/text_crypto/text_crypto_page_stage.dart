import '../../shared/secure_memory_consent_coordinator.dart';
import 'text_crypto_page_base.dart';
import 'text_crypto_page_dependencies.dart';

const Color _textCryptoStageAccent = Color(0xFF286F7D);

mixin TextCryptoPageStage<TConfig extends TextCryptoPageConfig>
    on TextCryptoPageStateBase<TConfig> {
  @override
  Widget textCryptoBuildStageCard(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        SecureMemoryDegradedBanner(
          controller: textCryptoCredential.memoryConsent,
          onRevoke: () {
            textCryptoCredential.memoryConsent.revoke();
            textCryptoClearSensitiveStateForBoundary();
          },
        ),
        if (textCryptoInputController.text.isNotEmpty)
          _textCryptoStageHeader(context),
        if (textCryptoStatusMessage != null || textCryptoError != null)
          CryptoActionFeedback(
            reveal:
                !textCryptoBusy &&
                (textCryptoError != null || textCryptoOutputText != null),
            message: textCryptoError ?? textCryptoStatusMessage!,
            child: textCryptoBuildStatusBlock(context, _textCryptoStageAccent),
          ),
      ],
    );
  }

  Widget _textCryptoStageHeader(BuildContext context) {
    final inputLimit = textCryptoIsEncrypt
        ? widget.plainUtf8Limit
        : textCryptoMaxBase64CharactersForEnvelopeBytes(
            widget.envelopeBytesLimit,
          );
    final size = textCryptoInputExceedsLimit
        ? '> ${formatCryptoBytes(inputLimit)}'
        : '${textCryptoInputDisplaySizeExact ? "" : "≥ "}${formatCryptoBytes(textCryptoInputDisplayBytes)}';
    return Text(
      cryptoToolText(
        context,
        'toolbox.crypto.text.stage_ready',
        params: {'size': size},
      ),
      style: Theme.of(context).textTheme.bodySmall,
    );
  }

  @override
  Widget textCryptoBuildStatusBlock(BuildContext context, Color accent) {
    final theme = Theme.of(context);
    final isError = textCryptoError != null;
    final color = isError ? theme.colorScheme.error : accent;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color.withValues(alpha: 0.22)),
      ),
      child: Text(
        textCryptoError ?? textCryptoStatusMessage ?? '',
        style: theme.textTheme.bodySmall?.copyWith(
          color: isError
              ? theme.colorScheme.error
              : theme.colorScheme.onSurface,
          height: 1.35,
        ),
      ),
    );
  }

  @override
  Widget textCryptoBuildModePanel(BuildContext context) {
    return CryptoToolSegmentedField<TextCryptoMode>(
      label: cryptoToolText(context, 'toolbox.crypto.text.mode_section'),
      inlineHelp: cryptoToolText(context, 'toolbox.crypto.text.mode_subtitle'),
      value: textCryptoMode,
      options: const <CryptoToolOption<TextCryptoMode>>[
        CryptoToolOption(
          value: TextCryptoMode.encrypt,
          labelKey: 'toolbox.crypto.text.mode_encrypt',
        ),
        CryptoToolOption(
          value: TextCryptoMode.decrypt,
          labelKey: 'toolbox.crypto.text.mode_decrypt',
        ),
      ],
      onChanged: textCryptoBusy ? null : _textCryptoChangeMode,
    );
  }

  void _textCryptoChangeMode(TextCryptoMode value) {
    if (value == textCryptoMode) return;
    textCryptoKeyFilePickerCoordinator.reset();
    textCryptoCredentialInput.clear();
    textCryptoRecipientKeyCredentialInput.clear();
    textCryptoSigningKeyCredentialInput.clear();
    setState(() {
      textCryptoMode = value;
      textCryptoUseManagedKey = false;
      textCryptoSigningKey = null;
      textCryptoSignatureMode = ToolboxCryptoSignatureMode.none;
      textCryptoRecipientKey = null;
      textCryptoVerificationKey = null;
      textCryptoManagedKeyRevision += 1;
      textCryptoOutputText = null;
      textCryptoStatusMessage = null;
      textCryptoError = null;
    });
    textCryptoHandleInputChanged(textCryptoInputController.text);
  }
}
