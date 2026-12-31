import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageGeneratePanel<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Widget asymmetricBuildGeneratePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.generate_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.generate_subtitle',
      ),
      children: <Widget>[
        asymmetricBuildAlgorithmPicker(context),
        if (asymmetricAlgorithm == ToolboxCryptoAsymmetricAlgorithm.ec) ...[
          const SizedBox(height: 12),
          CryptoToolSegmentedField<ToolboxCryptoEcCurve>(
            label: cryptoToolText(
              context,
              'toolbox.crypto.asymmetric.ec_curve_label',
            ),
            value: asymmetricCurve,
            options: const <CryptoToolOption<ToolboxCryptoEcCurve>>[
              CryptoToolOption(
                value: ToolboxCryptoEcCurve.p256,
                labelKey: 'toolbox.crypto.asymmetric.curve.p256',
              ),
              CryptoToolOption(
                value: ToolboxCryptoEcCurve.p384,
                labelKey: 'toolbox.crypto.asymmetric.curve.p384',
              ),
              CryptoToolOption(
                value: ToolboxCryptoEcCurve.p521,
                labelKey: 'toolbox.crypto.asymmetric.curve.p521',
              ),
            ],
            onChanged: asymmetricBusy
                ? (_) {}
                : (value) => setState(() => asymmetricCurve = value),
          ),
        ],
        const SizedBox(height: 12),
        SizedBox(
          width: double.infinity,
          child: FilledButton.icon(
            key: const ValueKey<String>('crypto_asymmetric_generate_button'),
            onPressed: asymmetricBusy ? null : asymmetricGenerateKeys,
            icon: const Icon(Icons.auto_fix_high_rounded),
            label: Text(
              asymmetricBusy
                  ? cryptoToolText(context, 'toolbox.crypto.common.working')
                  : cryptoToolText(
                      context,
                      'toolbox.crypto.asymmetric.generate_button',
                    ),
            ),
          ),
        ),
      ],
    );
  }

  @override
  Widget asymmetricBuildAlgorithmPicker(BuildContext context) {
    return CryptoToolSegmentedField<ToolboxCryptoAsymmetricAlgorithm>(
      label: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.algorithm_label',
      ),
      value: asymmetricAlgorithm,
      options: const <CryptoToolOption<ToolboxCryptoAsymmetricAlgorithm>>[
        CryptoToolOption<ToolboxCryptoAsymmetricAlgorithm>(
          value: ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
          labelKey: 'toolbox.crypto.asymmetric.algorithm.ml_dsa_65',
        ),
        CryptoToolOption<ToolboxCryptoAsymmetricAlgorithm>(
          value: ToolboxCryptoAsymmetricAlgorithm.ec,
          labelKey: 'toolbox.crypto.asymmetric.algorithm.ec_p256',
        ),
        CryptoToolOption<ToolboxCryptoAsymmetricAlgorithm>(
          value: ToolboxCryptoAsymmetricAlgorithm.sm2,
          labelKey: 'toolbox.crypto.asymmetric.algorithm.sm2_p256v1',
        ),
      ],
      onChanged: asymmetricBusy
          ? (_) {}
          : (value) => setState(() {
              asymmetricAlgorithm = value;
              if (value == ToolboxCryptoAsymmetricAlgorithm.ec &&
                  asymmetricCurve == ToolboxCryptoEcCurve.sm2p256v1) {
                asymmetricCurve = ToolboxCryptoEcCurve.p256;
              }
            }),
    );
  }
}
