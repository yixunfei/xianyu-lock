import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group(
    'ToolboxPublicSpaceDownloadService validation',
    _registerDownloadValidationTests,
  );
  group(
    'ToolboxPublicSpaceDownloadService private connectors',
    _registerPrivateConnectorTests,
  );
  group('ToolboxPublicSpaceConnectorRegistry', _registerRegistryTests);
}

void _registerDownloadValidationTests() {
  _registerDownloadValidationTestsPart1();
  _registerDownloadValidationTestsPart2();
}

void _registerPrivateConnectorTests() {
  test('supports an injected authenticated private connector', () async {
    final connector = _PrivateDownloadConnector();
    final registry = ToolboxPublicSpaceConnectorRegistry(
      <ToolboxPublicSpaceConnector>[connector],
    );
    final gateway = _FakeDownloadGateway();
    final service = ToolboxPublicSpaceDownloadService(
      registry: registry,
      gateway: gateway,
    );

    await service.download(url: 'https://vault.internal/object.bin');

    expect(
      gateway.resolved?.target.networkScope,
      ToolboxPublicSpaceNetworkScope.configuredPrivateEndpoint,
    );
    expect(gateway.resolved?.target.credentialHeaders, <String, String>{
      'authorization': 'Bearer test-token',
    });
    expect(connector.info.id.value, 'private.s3');
  });

  test('rejects unsafe connector credential headers', () {
    for (final header in <String>[
      'accept-encoding',
      'connection',
      'content-length',
      'cookie',
      'expect',
      'host',
      'keep-alive',
      'proxy-authorization',
      'proxy-connection',
      'te',
      'trailer',
      'transfer-encoding',
      'upgrade',
    ]) {
      _expectCredentialHeadersRejected(<String, String>{header: 'unsafe'});
    }
    _expectCredentialHeadersRejected(const <String, String>{
      'authorization ': 'Bearer token',
    });
    _expectCredentialHeadersRejected(const <String, String>{
      'authorization': 'Bearer\ttoken',
    });
    _expectCredentialHeadersRejected(const <String, String>{
      'Authorization': 'Bearer first',
      'authorization': 'Bearer second',
    });
  });

  test('rejects credentials from an anonymous public connector', () {
    final connector = _PrivateDownloadConnector(
      visibility: ToolboxPublicSpaceVisibility.publicAnonymous,
      networkScope: ToolboxPublicSpaceNetworkScope.publicInternet,
    );
    final service = ToolboxPublicSpaceDownloadService(
      registry: ToolboxPublicSpaceConnectorRegistry(
        <ToolboxPublicSpaceConnector>[connector],
      ),
      gateway: _FakeDownloadGateway(),
    );

    expect(
      () => service.download(url: 'https://vault.internal/object.bin'),
      throwsStateError,
    );
  });

  test('rejects private network scope from a public connector', () {
    final connector = _PrivateDownloadConnector(
      visibility: ToolboxPublicSpaceVisibility.publicAnonymous,
    );
    final service = ToolboxPublicSpaceDownloadService(
      registry: ToolboxPublicSpaceConnectorRegistry(
        <ToolboxPublicSpaceConnector>[connector],
      ),
      gateway: _FakeDownloadGateway(),
    );

    expect(
      () => service.download(url: 'https://vault.internal/object.bin'),
      throwsStateError,
    );
  });
}

void _expectCredentialHeadersRejected(Map<String, String> headers) {
  final connector = _PrivateDownloadConnector(credentialHeaders: headers);
  final service = ToolboxPublicSpaceDownloadService(
    registry: ToolboxPublicSpaceConnectorRegistry(<ToolboxPublicSpaceConnector>[
      connector,
    ]),
    gateway: _FakeDownloadGateway(),
  );
  expect(
    () => service.download(url: 'https://vault.internal/object.bin'),
    throwsStateError,
  );
}

void _registerRegistryTests() {
  test('rejects duplicate extensible connector IDs', () {
    expect(
      () => ToolboxPublicSpaceConnectorRegistry(<ToolboxPublicSpaceConnector>[
        _PrivateDownloadConnector(),
        _PrivateDownloadConnector(),
      ]),
      throwsArgumentError,
    );
  });

  test('built-in download allowlists remain provider-specific', () {
    final registry = ToolboxPublicShareService.registry;
    expect(
      registry
          .resolveDownload(Uri.parse('https://uguu.se/file.bin'))
          ?.target
          .connectorId,
      ToolboxPublicShareProviderId.uguu,
    );
    expect(
      registry
          .resolveDownload(Uri.parse('https://filebin.net/bin-id/file.bin'))
          ?.target
          .connectorId,
      ToolboxPublicShareProviderId.filebin,
    );
    expect(
      registry.resolveDownload(Uri.parse('https://eviluguu.se/file.bin')),
      isNull,
    );
    expect(
      registry.resolveDownload(
        Uri.parse('https://tmpfiles.org/shareid/file.bin'),
      ),
      isNull,
    );
    expect(
      registry.resolveDownload(Uri.parse('https://file.io/file.bin')),
      isNull,
    );
  });
}

ToolboxPublicSpaceDownloadService _service(_FakeDownloadGateway gateway) =>
    ToolboxPublicSpaceDownloadService(
      registry: ToolboxPublicShareService.registry,
      gateway: gateway,
    );

final class _FakeDownloadGateway implements ToolboxPublicSpaceDownloadGateway {
  var downloadCalls = 0;
  ToolboxPublicSpaceResolvedDownload? resolved;
  String? expectedSha256;

  @override
  bool get isSupported => true;

  @override
  bool get requiresExplicitSavePath => false;

  @override
  Future<ToolboxPublicSpaceDownloadResult> download({
    required ToolboxPublicSpaceResolvedDownload resolved,
    required String? expectedSha256,
    required ToolboxPublicShareCancellationToken cancellationToken,
    ToolboxPublicSpaceProgressCallback? onProgress,
  }) async {
    cancellationToken.throwIfCancelled();
    downloadCalls += 1;
    this.resolved = resolved;
    this.expectedSha256 = expectedSha256;
    return ToolboxPublicSpaceDownloadResult(
      connectorId: resolved.target.connectorId,
      fileName: resolved.target.suggestedFileName,
      path: 'fake.tmp',
      sizeBytes: 4,
      sha256: 'b' * 64,
    );
  }

  @override
  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    required String? selectedPath,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) async => ToolboxPublicSpaceExportResult(displayedName: download.fileName);

  @override
  Future<void> discard(ToolboxPublicSpaceDownloadResult download) async {}
}

final class _PrivateDownloadConnector
    implements ToolboxPublicSpaceDownloadConnector {
  _PrivateDownloadConnector({
    this.credentialHeaders = const <String, String>{
      'authorization': 'Bearer test-token',
    },
    this.visibility = ToolboxPublicSpaceVisibility.privateAuthenticated,
    this.networkScope =
        ToolboxPublicSpaceNetworkScope.configuredPrivateEndpoint,
  });

  final Map<String, String> credentialHeaders;
  final ToolboxPublicSpaceVisibility visibility;
  final ToolboxPublicSpaceNetworkScope networkScope;

  @override
  ToolboxPublicShareProviderInfo get info => ToolboxPublicShareProviderInfo(
    id: const ToolboxPublicShareProviderId('private.s3'),
    labelKey: 'private.label',
    descriptionKey: 'private.description',
    retentionPolicyKey: 'private.retention',
    networkNoticeKey: 'private.network',
    host: 'vault.internal',
    maxUploadBytes: null,
    maxDownloadBytes: 1024,
    expiryHint: 'configured',
    website: Uri.parse('https://vault.internal'),
    visibility: visibility,
  );

  @override
  ToolboxPublicSpaceDownloadTarget? resolveDownloadTarget(Uri uri) {
    if (uri.toString() != 'https://vault.internal/object.bin') {
      return null;
    }
    return ToolboxPublicSpaceDownloadTarget(
      connectorId: info.id,
      uri: uri,
      suggestedFileName: 'object.bin',
      maxBytes: 1024,
      networkScope: networkScope,
      credentialHeaders: credentialHeaders,
      retainCredentialHeadersOnSameOriginRedirect: true,
    );
  }

  @override
  bool allowsRedirect({
    required ToolboxPublicSpaceDownloadTarget target,
    required Uri source,
    required Uri destination,
    required int redirectCount,
  }) => source.origin == destination.origin && redirectCount <= 2;
}

void _registerDownloadValidationTestsPart1() {
  test('rejects arbitrary HTTPS URLs before invoking the gateway', () {
    final gateway = _FakeDownloadGateway();
    final service = _service(gateway);

    expect(
      () => service.download(url: 'https://example.com/file.bin'),
      throwsA(
        isA<ToolboxPublicSpaceDownloadException>().having(
          (error) => error.kind,
          'kind',
          ToolboxPublicSpaceDownloadFailureKind.unsupportedConnector,
        ),
      ),
    );
    expect(gateway.downloadCalls, 0);
  });

  test('normalizes invalid URL failures into the public-space domain', () {
    final service = _service(_FakeDownloadGateway());

    for (final url in <String>['', 'http://uguu.se/file.bin', ' bad url ']) {
      expect(
        () => service.download(url: url),
        throwsA(
          isA<ToolboxPublicSpaceDownloadException>().having(
            (error) => error.kind,
            'kind',
            ToolboxPublicSpaceDownloadFailureKind.invalidUrl,
          ),
        ),
        reason: url,
      );
    }
  });

  test(
    'delegates only a connector-recognized URL and normalized hash',
    () async {
      final gateway = _FakeDownloadGateway();
      final service = _service(gateway);
      final result = await service.download(
        url: 'https://uguu.se/file.bin',
        expectedSha256: 'A' * 64,
      );

      expect(gateway.downloadCalls, 1);
      expect(
        gateway.resolved?.target.connectorId,
        ToolboxPublicShareProviderId.uguu,
      );
      expect(gateway.expectedSha256, 'a' * 64);
      expect(result.sha256, 'b' * 64);
    },
  );
}

void _registerDownloadValidationTestsPart2() {
  test(
    'applies a stricter caller download limit without widening it',
    () async {
      final gateway = _FakeDownloadGateway();
      final service = _service(gateway);

      await service.download(
        url: 'https://filebin.net/bin-id/file.bin',
        maximumBytes: 4096,
      );
      expect(gateway.resolved?.target.maxBytes, 4096);

      await service.download(
        url: 'https://uguu.se/file.bin',
        maximumBytes: 1024 * 1024 * 1024,
      );
      expect(
        gateway.resolved?.target.maxBytes,
        ToolboxPublicShareService.providerInfo(
          ToolboxPublicShareProviderId.uguu,
        ).maxDownloadBytes,
      );
    },
  );

  test('rejects a non-positive caller limit before invoking the gateway', () {
    final gateway = _FakeDownloadGateway();
    final service = _service(gateway);

    expect(
      () => service.download(url: 'https://uguu.se/file.bin', maximumBytes: 0),
      throwsArgumentError,
    );
    expect(gateway.downloadCalls, 0);
  });

  test('rejects malformed SHA-256 before invoking the gateway', () {
    final gateway = _FakeDownloadGateway();
    final service = _service(gateway);

    expect(
      () => service.download(
        url: 'https://uguu.se/file.bin',
        expectedSha256: '1234',
      ),
      throwsA(
        isA<ToolboxPublicSpaceDownloadException>().having(
          (error) => error.kind,
          'kind',
          ToolboxPublicSpaceDownloadFailureKind.integrityMismatch,
        ),
      ),
    );
    expect(gateway.downloadCalls, 0);
  });
}
