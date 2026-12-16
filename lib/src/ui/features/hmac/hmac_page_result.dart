import 'hmac_page_base.dart';
import 'hmac_page_dependencies.dart';

mixin HmacPageResult<TConfig extends HmacPageConfig>
    on HmacPageStateBase<TConfig> {
  @override
  Widget hmacBuildResultPanel(BuildContext context) {
    final result = hmacResult;
    final matched = result == null
        ? null
        : hmacExpectedController.text.length > 4096
        ? false
        : hmacService.hmacDigestMatches(
            expected: hmacExpectedController.text,
            result: result,
          );
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hmac.result_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hmac.result_subtitle'),
      children: <Widget>[
        if (result == null)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.hmac.no_result'),
            ),
          )
        else ...<Widget>[
          CryptoToolPreviewFrame(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.hash.mode_label',
                  ),
                  value: cryptoToolText(
                    context,
                    hmacMode == HmacInputMode.text
                        ? 'toolbox.crypto.hash.mode_text'
                        : 'toolbox.crypto.hash.mode_file',
                  ),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.hash.algorithm_label',
                  ),
                  value: cryptoToolText(
                    context,
                    cryptoHmacAlgorithmKey(result.algorithm),
                  ),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(context, 'toolbox.crypto.common.size'),
                  value: formatCryptoBytes(result.inputBytes),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.hmac.hex_label',
                  ),
                  value: result.hex,
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.hash.base64_label',
                  ),
                  value: result.base64,
                ),

                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.hmac.compare_status',
                  ),
                  value: cryptoToolText(
                    context,
                    matched == null
                        ? 'toolbox.crypto.hash.compare_none'
                        : !matched && !_validDigest(result)
                        ? 'toolbox.crypto.hash.compare_invalid'
                        : matched
                        ? 'toolbox.crypto.hmac.compare_match'
                        : 'toolbox.crypto.hmac.compare_mismatch',
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          CryptoDigestActions(
            hex: result.hex,
            base64: result.base64,
            copy: hmacBusy ? null : hmacCopyText,
            clear: hmacBusy ? null : hmacClearResult,
          ),
        ],
      ],
    );
  }

  bool _validDigest(ToolboxCryptoHmacResult result) =>
      hmacService.isHmacDigestFormatValid(
        expected: hmacExpectedController.text,
        result: result,
      );
}
