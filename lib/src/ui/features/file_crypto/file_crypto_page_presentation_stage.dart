import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

mixin FileCryptoPagePresentationStage<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Widget fileCryptoBuildStageCard(BuildContext context) {
    if (fileCryptoStatusMessage == null && fileCryptoError == null) {
      return const SizedBox.shrink();
    }
    return CryptoActionFeedback(
      reveal:
          !fileCryptoBusy && (fileCryptoError != null || fileCryptoHasOutput),
      message: fileCryptoError ?? fileCryptoStatusMessage!,
      child: fileCryptoBuildStatusBlock(context),
    );
  }

  @override
  Widget fileCryptoBuildStatusBlock(BuildContext context) {
    final theme = Theme.of(context);
    final isError = fileCryptoError != null;
    final color = isError ? theme.colorScheme.error : const Color(0xFF286F7D);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.09),
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: color.withValues(alpha: 0.22)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (fileCryptoBusy &&
              !fileCryptoDownloadingSource &&
              !isError) ...<Widget>[
            LinearProgressIndicator(
              minHeight: 4,
              color: color,
              backgroundColor: color.withValues(alpha: 0.12),
            ),
            const SizedBox(height: 10),
          ],
          Text(
            fileCryptoError ?? fileCryptoStatusMessage ?? '',
            style: theme.textTheme.bodySmall?.copyWith(
              color: isError
                  ? theme.colorScheme.error
                  : theme.colorScheme.onSurface,
              height: 1.35,
            ),
          ),
          if (fileCryptoBusy && !isError) ...<Widget>[
            const SizedBox(height: 10),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Icon(Icons.security_rounded, size: 18, color: color),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    cryptoToolText(
                      context,
                      'toolbox.crypto.file.background_cancel_notice',
                    ),
                    softWrap: true,
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: theme.colorScheme.onSurfaceVariant,
                      height: 1.35,
                    ),
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}
