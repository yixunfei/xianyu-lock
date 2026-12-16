import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/public_space_download_gateway_io.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/public_space_download_store_io.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_download.dart';

void main() {
  test('public receiver rejects unknown and credential-bearing URLs before network I/O', () async {
    final downloader = SecureCommunicationPublicDownload();
    for (final text in [
      'https://example.com/carrier.png',
      'http://filebin.net/bin/carrier.png',
      'https://user:pass@filebin.net/bin/carrier.png',
      'https://filebin.net/bin/carrier.png#locator',
    ]) {
      expect(
        () => downloader.fetch(Uri.parse(text)),
        throwsA(isA<ToolboxPublicSpaceDownloadException>()),
      );
    }
    await downloader.close();
  });

  test('product gateway blocks private numeric targets and removes owned temporary files', () async {
    final root = await Directory.systemTemp.createTemp('cvt-public-policy-');
    addTearDown(() => root.delete(recursive: true));
    final service = ToolboxPublicSpaceDownloadService(
      registry: ToolboxPublicSpaceConnectorRegistry([_NumericConnector()]),
      gateway: ToolboxPublicSpaceIoDownloadGateway(
        requireConfirmedCleanup: true,
        store: ToolboxPublicSpaceDownloadStore(
          temporaryDirectoryProvider: () async => root,
        ),
      ),
    );
    final download = SecureCommunicationPublicDownload(service: service);
    addTearDown(download.close);
    await expectLater(
      download.fetch(Uri.parse('https://127.0.0.1/carrier.png')),
      throwsA(
        isA<ToolboxPublicSpaceDownloadException>().having(
          (e) => e.kind,
          'failure kind',
          ToolboxPublicSpaceDownloadFailureKind.privateAddress,
        ),
      ),
    );
    expect(await root.list().toList(), isEmpty);
  }, timeout: const Timeout(Duration(seconds: 10)));
}

final class _NumericConnector implements ToolboxPublicSpaceDownloadConnector {
  @override
  ToolboxPublicShareProviderInfo get info =>
      ToolboxPublicShareService.providerInfo(
        ToolboxPublicShareProviderId.filebin,
      );

  @override
  ToolboxPublicSpaceDownloadTarget? resolveDownloadTarget(Uri uri) =>
      ToolboxPublicSpaceDownloadTarget(
        connectorId: info.id,
        uri: uri,
        suggestedFileName: 'carrier.png',
        maxBytes: 1024,
        networkScope: ToolboxPublicSpaceNetworkScope.publicInternet,
      );

  @override
  bool allowsRedirect({
    required ToolboxPublicSpaceDownloadTarget target,
    required Uri source,
    required Uri destination,
    required int redirectCount,
  }) => false;
}
