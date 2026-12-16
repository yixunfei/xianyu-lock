import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/public_share_panel.dart';

void main() {
  tearDown(AppI18nCatalog.resetForTesting);

  testWidgets('public-share panel exposes only verified direct channels', (
    WidgetTester tester,
  ) async {
    _installPublicShareTexts();
    var selected = ToolboxPublicShareProviderId.uguu;
    var uploadCount = 0;

    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: StatefulBuilder(
              builder: (context, setState) => ToolboxPublicSharePanel(
                title: 'Public temporary share',
                riskText: 'Public link risk',
                waitingText: 'No link yet',
                uploadLabel: 'Upload',
                uploadingLabel: 'Uploading',
                copyLabel: 'Copy',
                openLabel: 'Open',
                provider: selected,
                providers: ToolboxPublicShareService.providers,
                result: null,
                busy: false,
                uploading: false,
                onProviderChanged: (provider) {
                  setState(() => selected = provider);
                },
                onUpload: () => uploadCount += 1,
                onCopy: () {},
                onOpen: () {},
                formatBytes: (bytes) => '$bytes B',
              ),
            ),
          ),
        ),
      ),
    );

    expect(find.text('Temporary policy: 3h'), findsOneWidget);
    await tester.tap(
      find.byKey(const ValueKey<String>('public_share_provider_dropdown')),
    );
    await tester.pumpAndSettle();

    for (final label in <String>['Uguu', 'Filebin']) {
      expect(find.text(label), findsWidgets);
    }
    for (final removed in <String>[
      'tmpfiles.org',
      'File.io',
      '0x0.st',
      'SwissTransfer',
      'Wenshushu',
      'Litterbox',
    ]) {
      expect(find.text(removed), findsNothing);
    }

    await tester.tap(find.text('Filebin').last);
    await tester.pumpAndSettle();
    expect(selected, ToolboxPublicShareProviderId.filebin);
    expect(
      find.text('Filebin is not deleted automatically after reading'),
      findsOneWidget,
    );

    await tester.tap(find.text('Upload'));
    expect(uploadCount, 1);
  });
}

void _installPublicShareTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.public_share.channel': 'Share channel',
      'toolbox.crypto.public_share.expiry': 'Temporary policy: {expiry}',
      'toolbox.crypto.public_share.provider_uguu': 'Uguu',
      'toolbox.crypto.public_share.provider_filebin': 'Filebin',
      'toolbox.crypto.public_share.description_uguu': 'Uguu description',
      'toolbox.crypto.public_share.retention_uguu': 'Uguu retention',
      'toolbox.crypto.public_share.network_uguu': 'Uguu network warning',
      'toolbox.crypto.public_share.description_filebin':
          'Filebin confirmation-page description',
      'toolbox.crypto.public_share.retention_filebin':
          'Filebin is not deleted automatically after reading',
      'toolbox.crypto.public_share.network_filebin':
          'Filebin cookie and redirect warning',
    },
  });
}
