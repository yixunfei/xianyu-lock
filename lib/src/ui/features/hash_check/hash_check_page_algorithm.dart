import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

mixin HashCheckPageAlgorithm<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  Widget hashCheckBuildAlgorithmPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hash.algorithm_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.hash.algorithm_subtitle',
      ),
      children: <Widget>[
        CryptoToolSegmentedField<ToolboxCryptoStreamHashAlgorithm>(
          label: cryptoToolText(context, 'toolbox.crypto.hash.algorithm_label'),
          value: hashCheckAlgorithm,
          options: const <CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>>[
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.md5,
              labelKey: 'toolbox.crypto.hash.algorithm.md5',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.sha1,
              labelKey: 'toolbox.crypto.hash.algorithm.sha1',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.sha256,
              labelKey: 'toolbox.crypto.hash.algorithm.sha256',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.sha384,
              labelKey: 'toolbox.crypto.hash.algorithm.sha384',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.sha512,
              labelKey: 'toolbox.crypto.hash.algorithm.sha512',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.sha3_256,
              labelKey: 'toolbox.crypto.hash.algorithm.sha3_256',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.sha3_512,
              labelKey: 'toolbox.crypto.hash.algorithm.sha3_512',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.blake2b256,
              labelKey: 'toolbox.crypto.hash.algorithm.blake2b_256',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.blake2b512,
              labelKey: 'toolbox.crypto.hash.algorithm.blake2b_512',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.whirlpool,
              labelKey: 'toolbox.crypto.hash.algorithm.whirlpool',
            ),
            CryptoToolOption<ToolboxCryptoStreamHashAlgorithm>(
              value: ToolboxCryptoStreamHashAlgorithm.sm3,
              labelKey: 'toolbox.crypto.hash.algorithm.sm3',
            ),
          ],
          onChanged: hashCheckBusy
              ? (_) {}
              : (value) {
                  hashCheckInvalidateActiveOperation();
                  setState(() {
                    hashCheckAlgorithm = value;
                    hashCheckResult = null;
                    hashCheckStatusMessage = null;
                    hashCheckError = null;
                  });
                },
        ),
      ],
    );
  }

  @override
  Widget hashCheckBuildComparePanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hash.compare_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hash.compare_subtitle'),
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('hash_check_expected_field'),
          controller: hashCheckExpectedController,
          enabled: !hashCheckBusy,
          minLines: 2,
          maxLines: 4,
          autocorrect: false,
          enableSuggestions: false,
          enableIMEPersonalizedLearning: false,
          smartDashesType: SmartDashesType.disabled,
          smartQuotesType: SmartQuotesType.disabled,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.hash.expected_label',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.hash.expected_helper',
            ),
          ),
          onChanged: (_) {
            hashCheckInvalidateActiveOperation();
            setState(() {});
          },
        ),
      ],
    );
  }
}
