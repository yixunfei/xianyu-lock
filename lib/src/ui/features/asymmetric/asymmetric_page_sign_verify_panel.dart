import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageSignVerifyPanel<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Widget asymmetricBuildSignVerifyPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.asymmetric.sign_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.sign_subtitle',
      ),
      children: <Widget>[
        asymmetricBuildLargeTextField(
          context,
          controller: asymmetricMessageController,
          labelKey: 'toolbox.crypto.asymmetric.message_label',
          fieldKey: 'crypto_asymmetric_message_field',
          sensitiveInput: true,
          writingContent: true,
        ),
        const SizedBox(height: 12),
        if (asymmetricPrivateKeyHandle == null)
          asymmetricKeyManagementLink(
            context,
            'toolbox.crypto.asymmetric.before_signing',
          ),
        const SizedBox(height: 12),
        asymmetricBuildLargeTextField(
          context,
          controller: asymmetricPublicKeyController,
          labelKey: 'toolbox.crypto.asymmetric.public_key_label',
          fieldKey: 'crypto_asymmetric_public_key_field',
          integritySensitiveInput: true,
        ),
        const SizedBox(height: 12),
        asymmetricBuildLargeTextField(
          context,
          controller: asymmetricSignatureController,
          labelKey: 'toolbox.crypto.asymmetric.signature_label',
          fieldKey: 'crypto_asymmetric_signature_field',
          integritySensitiveInput: true,
        ),
        if (asymmetricVerifyStatusKey != null) ...<Widget>[
          const SizedBox(height: 12),
          CryptoToolPreviewFrame(
            child: Text(cryptoToolText(context, asymmetricVerifyStatusKey!)),
          ),
        ],
        const SizedBox(height: 12),
        LayoutBuilder(
          builder: (context, constraints) {
            final signButton = FilledButton.icon(
              key: const ValueKey<String>('crypto_asymmetric_sign_button'),
              onPressed: asymmetricBusy ? null : asymmetricSignMessage,
              icon: const Icon(Icons.draw_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.sign_button',
                ),
              ),
            );
            final verifyButton = OutlinedButton.icon(
              key: const ValueKey<String>('crypto_asymmetric_verify_button'),
              onPressed: asymmetricBusy ? null : asymmetricVerifyMessage,
              icon: const Icon(Icons.verified_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.verify_button',
                ),
              ),
            );
            if (constraints.maxWidth < 420) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  signButton,
                  const SizedBox(height: 10),
                  verifyButton,
                ],
              );
            }
            return Row(
              children: <Widget>[
                Expanded(child: signButton),
                const SizedBox(width: 10),
                Expanded(child: verifyButton),
              ],
            );
          },
        ),
      ],
    );
  }
}
