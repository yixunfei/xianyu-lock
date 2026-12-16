import 'key_files_page_base.dart';
import 'key_files_page_dependencies.dart';

mixin KeyFilesPageRisks<TConfig extends KeyFilesPageConfig>
    on KeyFilesPageStateBase<TConfig> {
  @override
  Future<bool> keyFilesConfirmKeyFileDerivationRisks(List<String> risks) async {
    if (risks.isEmpty || !mounted) {
      return true;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) {
        return PopScope(
          canPop: false,
          child: AlertDialog(
            key: const ValueKey<String>(
              'crypto_keyfile_derivation_risk_dialog',
            ),
            title: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.keyfile.risk_title',
              ),
            ),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: <Widget>[
                  Text(
                    cryptoToolText(
                      dialogContext,
                      'toolbox.crypto.file.risk_intro',
                    ),
                  ),
                  const SizedBox(height: 12),
                  ...risks.map(
                    (risk) => Padding(
                      padding: const EdgeInsets.only(bottom: 10),
                      child: Row(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: <Widget>[
                          Icon(
                            Icons.warning_amber_rounded,
                            size: 20,
                            color: Theme.of(dialogContext).colorScheme.error,
                          ),
                          const SizedBox(width: 8),
                          Expanded(child: Text(risk)),
                        ],
                      ),
                    ),
                  ),
                  const SizedBox(height: 4),
                  SizedBox(
                    height: 48,
                    child: OutlinedButton(
                      key: const ValueKey<String>(
                        'crypto_keyfile_derivation_risk_cancel',
                      ),
                      onPressed: () => Navigator.of(dialogContext).pop(false),
                      child: Text(cryptoToolText(dialogContext, 'cancel')),
                    ),
                  ),
                  const SizedBox(height: 10),
                  SizedBox(
                    height: 48,
                    child: FilledButton(
                      key: const ValueKey<String>(
                        'crypto_keyfile_derivation_risk_continue',
                      ),
                      onPressed: () => Navigator.of(dialogContext).pop(true),
                      child: Text(
                        cryptoToolText(
                          dialogContext,
                          'toolbox.crypto.file.risk_continue',
                        ),
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
    return mounted && confirmed == true;
  }
}
