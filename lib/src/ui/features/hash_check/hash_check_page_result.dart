import 'hash_check_page_base.dart';
import 'hash_check_page_dependencies.dart';

mixin HashCheckPageResult<TConfig extends HashCheckPageConfig>
    on HashCheckPageStateBase<TConfig> {
  @override
  Widget hashCheckBuildActionPanel(BuildContext context) {
    return SizedBox(
      width: double.infinity,
      child: FilledButton.icon(
        key: const ValueKey<String>('hash_check_calculate_button'),
        onPressed: hashCheckBusy ? hashCheckCancelHash : hashCheckCalculateHash,
        style: FilledButton.styleFrom(
          minimumSize: const Size(0, ToolboxUiTokens.editActionSize),
        ),
        icon: Icon(
          hashCheckBusy ? Icons.close_rounded : Icons.functions_rounded,
        ),
        label: Text(
          hashCheckBusy
              ? cryptoToolText(context, 'cancel')
              : cryptoToolText(context, 'toolbox.crypto.hash.calculate_button'),
        ),
      ),
    );
  }

  @override
  Widget hashCheckBuildResultPanel(BuildContext context) {
    final result = hashCheckResult;
    final matched = result == null ? null : hashCheckCompareResult(result);
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.hash.result_section'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.hash.result_subtitle'),
      children: <Widget>[
        if (result == null)
          CryptoToolPreviewFrame(
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.hash.no_result'),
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
                    hashCheckMode == HashInputMode.text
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
                    hashStreamAlgorithmKey(result.algorithm),
                  ),
                ),
                CryptoMetricRow(
                  label: cryptoToolText(
                    context,
                    'toolbox.crypto.hash.hex_label',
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
                    'toolbox.crypto.hash.compare_status',
                  ),
                  value: cryptoToolText(
                    context,
                    matched == null
                        ? 'toolbox.crypto.hash.compare_none'
                        : !matched && !_validDigest(result)
                        ? 'toolbox.crypto.hash.compare_invalid'
                        : matched
                        ? 'toolbox.crypto.hash.compare_match'
                        : 'toolbox.crypto.hash.compare_mismatch',
                  ),
                ),
              ],
            ),
          ),
          const SizedBox(height: 12),
          CryptoDigestActions(
            hex: result.hex,
            base64: result.base64,
            copy: hashCheckBusy ? null : hashCheckCopyText,
            clear: hashCheckBusy ? null : hashCheckClearResult,
          ),
        ],
      ],
    );
  }

  bool _validDigest(ToolboxCryptoStreamHashResult result) {
    final input = compactCryptoHashDigest(
      hashCheckExpectedController.text,
      maximumUtf8Bytes: widget.expectedDigestUtf8Limit,
    );
    final size = cryptoHashDigestByteLength(result.hex);
    return input != null &&
        size != null &&
        (isCryptoHashHexDigest(input, size) ||
            isCryptoHashBase64Digest(input, size));
  }
}
