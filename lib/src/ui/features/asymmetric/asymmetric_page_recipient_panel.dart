import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageRecipientPanel<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Widget asymmetricBuildRecipientPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.public_encrypt_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.public_encrypt_subtitle',
      ),
      children: <Widget>[
        asymmetricBuildLargeTextField(
          context,
          controller: asymmetricMessageController,
          labelKey: 'toolbox.crypto.asymmetric.public_plain_label',
          fieldKey: 'crypto_asymmetric_message_field',
          sensitiveInput: true,
          writingContent: true,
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
          controller: asymmetricCipherController,
          labelKey: 'toolbox.crypto.asymmetric.cipher_label',
          fieldKey: 'crypto_asymmetric_cipher_field',
          integritySensitiveInput: true,
        ),
        const SizedBox(height: 12),
        if (asymmetricPrivateKeyHandle == null)
          asymmetricKeyManagementLink(
            context,
            'toolbox.crypto.asymmetric.before_decrypting',
          ),
        if (asymmetricPlainOutput != null) ...<Widget>[
          const SizedBox(height: 12),
          CryptoToolPreviewFrame(
            child: CipherVaultSensitiveText(
              asymmetricPlainOutput!,
              key: const ValueKey<String>('crypto_asymmetric_plain_output'),
            ),
          ),
          const SizedBox(height: 8),
          Align(
            alignment: Alignment.centerRight,
            child: OutlinedButton.icon(
              key: const ValueKey<String>(
                'crypto_asymmetric_copy_plain_output',
              ),
              onPressed: asymmetricBusy
                  ? null
                  : () => asymmetricCopyText(
                      asymmetricPlainOutput!,
                      sensitive: true,
                    ),
              icon: const Icon(Icons.copy_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.copy_button',
                ),
              ),
            ),
          ),
        ],
        const SizedBox(height: 12),
        LayoutBuilder(
          builder: (context, constraints) {
            final encryptButton = FilledButton.icon(
              key: const ValueKey<String>('crypto_asymmetric_encrypt_button'),
              onPressed: asymmetricBusy ? null : asymmetricEncryptSmallText,
              icon: const Icon(Icons.lock_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.encrypt_button',
                ),
              ),
            );
            final decryptButton = OutlinedButton.icon(
              key: const ValueKey<String>('crypto_asymmetric_decrypt_button'),
              onPressed: asymmetricBusy ? null : asymmetricDecryptSmallText,
              icon: const Icon(Icons.lock_open_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.asymmetric.decrypt_button',
                ),
              ),
            );
            if (constraints.maxWidth < 420) {
              return Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  encryptButton,
                  const SizedBox(height: 10),
                  decryptButton,
                ],
              );
            }
            return Row(
              children: <Widget>[
                Expanded(child: encryptButton),
                const SizedBox(width: 10),
                Expanded(child: decryptButton),
              ],
            );
          },
        ),
      ],
    );
  }
}
