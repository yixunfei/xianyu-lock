import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/public_share_error_text.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/public_space_download_error_text.dart';

void main() {
  tearDown(AppI18nCatalog.resetForTesting);
  _registerFriendlyErrorTest();
  _registerDetailedErrorTest();
  _registerSanitizerLimitTest();
}

void _registerFriendlyErrorTest() {
  testWidgets('public-share errors map to redacted actionable copy', (
    WidgetTester tester,
  ) async {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'toolbox.crypto.public_share.error_invalid_payload': 'invalid payload',
        'toolbox.crypto.public_share.error_upload_limit': 'upload limit',
        'toolbox.crypto.public_share.error_source_changed': 'source changed',
        'toolbox.crypto.public_share.error_transport': 'transport failed',
        'toolbox.crypto.public_share.error_rejected': 'provider rejected',
        'toolbox.crypto.public_share.error_invalid_response':
            'invalid response',
        'toolbox.crypto.error.operation_failed_redacted': 'redacted failure',
      },
    });
    final context = await _pumpContext(tester);

    final expected = <ToolboxPublicShareFailureKind, String>{
      ToolboxPublicShareFailureKind.invalidPayload: 'invalid payload',
      ToolboxPublicShareFailureKind.uploadLimit: 'upload limit',
      ToolboxPublicShareFailureKind.sourceChanged: 'source changed',
      ToolboxPublicShareFailureKind.transport: 'transport failed',
      ToolboxPublicShareFailureKind.rejected: 'provider rejected',
      ToolboxPublicShareFailureKind.invalidResponse: 'invalid response',
      ToolboxPublicShareFailureKind.unknown: 'redacted failure',
    };
    for (final entry in expected.entries) {
      final text = publicShareFriendlyErrorText(
        context,
        ToolboxPublicShareException(
          'untrusted provider detail must stay hidden',
          kind: entry.key,
          technicalDetails: 'Authorization: Bearer quick-upload-secret',
        ),
      );
      expect(text, entry.value);
      expect(text, isNot(contains('untrusted provider detail')));
      expect(text, isNot(contains('quick-upload-secret')));
    }
  });
}

void _registerDetailedErrorTest() {
  testWidgets('standalone public space exposes bounded sanitized details', (
    WidgetTester tester,
  ) async {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'toolbox.crypto.public_share.error_transport': 'upload failed',
        'toolbox.crypto.public_space.error_invalid_response': 'download failed',
      },
    });
    final context = await _pumpContext(tester);

    final uploadText = publicSpaceUploadDetailedErrorText(
      context,
      const ToolboxPublicShareException(
        'TLS handshake failed.',
        kind: ToolboxPublicShareFailureKind.transport,
        statusCode: 503,
        technicalDetails:
            'Authorization: Bearer upload-secret\n'
            'https://example.test/failure?token=query-secret\n'
            'https://limewire.com/d/example#fragment-secret',
      ),
    );
    final downloadText = publicSpaceDownloadDetailedErrorText(
      context,
      const ToolboxPublicSpaceDownloadException(
        'The confirmation page repeated.',
        kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
        technicalDetails: 'Cookie: session=download-secret',
      ),
    );

    expect(uploadText, contains('kind=transport'));
    expect(uploadText, contains('httpStatus=503'));
    expect(uploadText, contains('TLS handshake failed.'));
    expect(uploadText, isNot(contains('upload-secret')));
    expect(uploadText, isNot(contains('query-secret')));
    expect(uploadText, isNot(contains('fragment-secret')));
    expect(downloadText, contains('kind=invalidResponse'));
    expect(downloadText, contains('confirmation page repeated'));
    expect(downloadText, isNot(contains('download-secret')));
  });
}

void _registerSanitizerLimitTest() {
  test('technical details remove controls and enforce the display limit', () {
    final sanitized = ToolboxPublicSpaceErrorDetails.sanitize(
      'prefix\u0000${'x' * 4096}',
    );

    expect(sanitized, isNot(contains('\u0000')));
    expect(
      sanitized!.length,
      lessThanOrEqualTo(ToolboxPublicSpaceErrorDetails.maxDisplayedCharacters),
    );
    expect(sanitized, endsWith('[details truncated]'));
  });

  test('technical details redact Unix-style local paths', () {
    final sanitized = ToolboxPublicSpaceErrorDetails.sanitize(
      'open failed: /data/user/0/app.example/files/cache.bin',
    );

    expect(sanitized, contains('[LOCAL_PATH]'));
    expect(sanitized, isNot(contains('/data/user/0')));
  });
}

Future<BuildContext> _pumpContext(WidgetTester tester) async {
  late BuildContext context;
  await tester.pumpWidget(
    MaterialApp(
      home: Builder(
        builder: (buildContext) {
          context = buildContext;
          return const SizedBox.shrink();
        },
      ),
    ),
  );
  return context;
}
