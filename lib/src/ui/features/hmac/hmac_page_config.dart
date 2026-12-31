import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

mixin HmacPageConfigPresentation<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  Widget hmacBuildSecretPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hmac.secret_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hmac.secret_subtitle'),
      children: <Widget>[
        CipherVaultSensitiveTextInputBoundary(
          child: TextField(
            key: const ValueKey<String>('crypto_hmac_secret_field'),
            controller: hmacSecretController,
            enabled: !hmacBusy,
            obscureText: true,
            enableIMEPersonalizedLearning: false,
            contextMenuBuilder: sensitiveTextFieldContextMenuBuilder,
            autocorrect: false,
            enableSuggestions: false,
            decoration: InputDecoration(
              labelText: cryptoToolText(
                context,
                'toolbox.crypto.hmac.secret_label',
              ),
              helperText: cryptoToolText(
                context,
                'toolbox.crypto.hmac.secret_helper',
              ),
            ),
            onChanged: (_) => hmacClearResult(),
          ),
        ),
      ],
    );
  }

  @override
  Widget hmacBuildAlgorithmPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hmac.algorithm_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.hmac.algorithm_subtitle',
      ),
      children: <Widget>[
        CryptoToolSegmentedField<ToolboxCryptoHmacAlgorithm>(
          label: cryptoToolText(context, 'toolbox.crypto.hash.algorithm_label'),
          value: hmacAlgorithm,
          options: const <CryptoToolOption<ToolboxCryptoHmacAlgorithm>>[
            CryptoToolOption<ToolboxCryptoHmacAlgorithm>(
              value: ToolboxCryptoHmacAlgorithm.sha1,
              labelKey: 'toolbox.crypto.hash.algorithm.sha1',
            ),
            CryptoToolOption<ToolboxCryptoHmacAlgorithm>(
              value: ToolboxCryptoHmacAlgorithm.sha256,
              labelKey: 'toolbox.crypto.hash.algorithm.sha256',
            ),
            CryptoToolOption<ToolboxCryptoHmacAlgorithm>(
              value: ToolboxCryptoHmacAlgorithm.sha512,
              labelKey: 'toolbox.crypto.hash.algorithm.sha512',
            ),
            CryptoToolOption<ToolboxCryptoHmacAlgorithm>(
              value: ToolboxCryptoHmacAlgorithm.sm3,
              labelKey: 'toolbox.crypto.hash.algorithm.sm3',
            ),
          ],
          onChanged: hmacBusy
              ? (_) {}
              : (value) {
                  setState(() {
                    hmacAlgorithm = value;
                    hmacResult = null;
                    hmacError = null;
                    hmacStatusMessage = null;
                  });
                },
        ),
      ],
    );
  }

  @override
  Widget hmacBuildComparePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hmac.compare_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hmac.compare_subtitle'),
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('crypto_hmac_expected_field'),
          controller: hmacExpectedController,
          enabled: !hmacBusy,
          minLines: 2,
          maxLines: 4,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.hmac.expected_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.hmac.expected_helper',
            ),
          ),
          onChanged: (_) => setState(() {}),
        ),
      ],
    );
  }

  @override
  Widget hmacBuildActionButton(BuildContext context) {
    return SizedBox(
      width: double.infinity,
      child: FilledButton.icon(
        key: const ValueKey<String>('crypto_hmac_calculate_button'),
        onPressed: hmacBusy ? null : hmacCalculate,
        icon: const Icon(Icons.verified_rounded),
        label: Text(
          hmacBusy
              ? cryptoToolText(context, 'toolbox.crypto.common.working')
              : cryptoToolText(context, 'toolbox.crypto.hmac.calculate_button'),
        ),
      ),
    );
  }
}
