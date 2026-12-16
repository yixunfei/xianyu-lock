import 'package:cipher_vault_toolbox/src/core/io/document_source_failure.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_artifact_labels.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_operation_status.dart';

void main() {
  test('attachment document failures reach the communication status', () {
    for (final language in AppI18n.supportedLanguages) {
      final i18n = AppI18n(language);
      expect(
        communicationOperationError(
          DocumentSourceFailure.documentAccessDenied,
          i18n: i18n,
        ),
        i18n.t('toolbox.crypto.file.error.document_access_denied'),
      );
      expect(
        communicationOperationError(
          DocumentSourceFailure.readFailed,
          i18n: i18n,
        ),
        i18n.t('toolbox.crypto.file.error.source_read_failed'),
      );
    }
  });

  test(
    'all protocol artifact kinds have explicit labels in every language',
    () {
      for (final language in AppI18n.supportedLanguages) {
        for (final kind in SecureCommunicationArtifact.kinds) {
          final label = AppI18nCatalog.lookup(
            language,
            'toolbox.crypto.secure_communication.artifact.$kind',
          );
          expect(label, isNotNull, reason: '$language: $kind');
          expect(
            communicationArtifactLabel(kind, i18n: AppI18n(language)),
            label,
          );
          expect(
            label,
            isNot(
              communicationArtifactLabel(
                'unsupported',
                i18n: AppI18n(language),
              ),
            ),
          );
        }
      }
    },
  );
  test(
    'every domain issue and completion is localized in all seven languages',
    () {
      for (final language in AppI18n.supportedLanguages) {
        final i18n = AppI18n(language);
        for (final issue in CommunicationOperationIssue.values) {
          final message = communicationOperationError(issue, i18n: i18n);
          expect(message, isNotEmpty);
          expect(message, isNot(contains('toolbox.')));
          if (!['zh', 'en'].contains(language)) {
            expect(
              message,
              isNot(communicationOperationError(issue, i18n: AppI18n('en'))),
              reason: '$language: $issue',
            );
          }
        }
        for (final result in CommunicationOperationCompletion.values) {
          expect(communicationOperationSuccess(result, i18n: i18n), isNotEmpty);
        }
      }
    },
  );
}
