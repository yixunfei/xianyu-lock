import 'file_crypto_page_base.dart';
import 'file_crypto_page_dependencies.dart';

mixin FileCryptoPagePresentationShell<TConfig extends FileCryptoPageConfig>
    on FileCryptoPageStateBase<TConfig> {
  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      showPageHeader: false,
      clearOnRetainedBlur: fileCryptoClearSensitiveStateForBoundary,
      title: cryptoToolText(context, 'toolbox.crypto.file.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.file.subtitle'),
      bodyOverlay: fileCryptoBusy && !fileCryptoDownloadingSource
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('file_crypto_busy_overlay'),
              message:
                  fileCryptoStatusMessage ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
              accent: const Color(0xFF286F7D),
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SecureMemoryDegradedBanner(
            controller: fileCryptoCredential.memoryConsent,
            onRevoke: () {
              fileCryptoCredentialInput.clear();
              fileCryptoCredential.memoryConsent.revoke();
            },
          ),
          fileCryptoBuildModePanel(context),
          const SizedBox(height: 14),
          fileCryptoBuildSourcePanel(context),
          if (fileCryptoIsEncrypt) ...<Widget>[
            const SizedBox(height: 14),
            fileCryptoBuildEncryptionPanel(context),
          ],
          const SizedBox(height: 14),
          fileCryptoBuildCredentialPanel(context),
          if (!fileCryptoIsEncrypt) ...[
            const SizedBox(height: 14),
            fileCryptoBuildLimitControls(context),
          ],
          const SizedBox(height: 14),
          fileCryptoBuildActionPanel(context),
          const SizedBox(height: 14),
          fileCryptoBuildStageCard(context),
          const SizedBox(height: 14),
          fileCryptoBuildResultPanel(context),
        ],
      ),
    );
  }
}
