import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;

import '../../application/public_space_connector.dart';
import '../../domain/public_space_download_models.dart';
import '../../domain/public_space_limits.dart';
import '../../domain/public_space_models.dart';
import '../public_space_download_url_policy.dart';
import '../public_space_file_names.dart';
import '../public_space_http_support.dart';
import '../public_space_response_parser.dart';

final class ToolboxPublicSpaceFilebinConnector
    implements
        ToolboxPublicSpaceUploadConnector,
        ToolboxPublicSpaceDownloadConnector {
  const ToolboxPublicSpaceFilebinConnector();

  static final RegExp _sha256Pattern = RegExp(r'^[0-9a-f]{64}$');

  @override
  ToolboxPublicShareProviderInfo get info => ToolboxPublicShareProviderInfo(
    id: ToolboxPublicShareProviderId.filebin,
    labelKey: 'toolbox.crypto.public_share.provider_filebin',
    descriptionKey: 'toolbox.crypto.public_share.description_filebin',
    retentionPolicyKey: 'toolbox.crypto.public_share.retention_filebin',
    networkNoticeKey: 'toolbox.crypto.public_share.network_filebin',
    host: 'filebin.net',
    maxUploadBytes: ToolboxPublicShareLimits.maxFilebinUploadBytes,
    maxDownloadBytes: ToolboxPublicShareLimits.maxFilebinUploadBytes,
    expiryHint: '7d',
    website: Uri.parse('https://filebin.net'),
  );

  @override
  ToolboxPublicSpaceDownloadTarget? resolveDownloadTarget(Uri uri) {
    if (!publicSpaceMatchesInitialUrl(
      uri,
      host: 'filebin.net',
      pathSegments: 2,
    )) {
      return null;
    }
    return ToolboxPublicSpaceDownloadTarget(
      connectorId: info.id,
      uri: uri,
      suggestedFileName: ToolboxPublicShareFileNames.safeDownloadName(
        uri.pathSegments.last,
      ),
      maxBytes: info.maxDownloadBytes,
      networkScope: ToolboxPublicSpaceNetworkScope.publicInternet,
    );
  }

  @override
  bool allowsRedirect({
    required ToolboxPublicSpaceDownloadTarget target,
    required Uri source,
    required Uri destination,
    required int redirectCount,
  }) {
    return redirectCount <= ToolboxPublicShareLimits.maxDownloadRedirects &&
        publicSpaceIsSafeHttpsUri(destination, allowQuery: true);
  }

  @override
  Future<ToolboxPublicShareResult> upload({
    required ToolboxPublicSharePayload payload,
    http.Client? client,
    ToolboxPublicShareCancellationToken? cancellationToken,
  }) async {
    final bin = ToolboxPublicShareFileNames.randomBinName();
    final remoteName = ToolboxPublicShareFileNames.randomUploadName(
      payload.fileName,
    );
    final endpoint = Uri.https('filebin.net', '/$bin/$remoteName');
    final digest = _UploadDigest();
    final body = await ToolboxPublicShareHttpSupport.sendRaw(
      endpoint: endpoint,
      payload: ToolboxPublicSharePayload.stream(
        fileName: payload.fileName,
        mediaType: payload.mediaType,
        sizeBytes: payload.sizeBytes,
        stream: () => digest.track(payload.openStream()),
      ),
      client: client,
      cancellationToken: cancellationToken,
      headers: const <String, String>{'Accept': 'application/json'},
    );
    final response = ToolboxPublicShareResponseParser.jsonMap(body, 'Filebin');
    final binMetadata = ToolboxPublicShareResponseParser.mapValue(
      response['bin'],
    );
    final fileMetadata = ToolboxPublicShareResponseParser.mapValue(
      response['file'],
    );
    if (binMetadata == null || fileMetadata == null) {
      throw const ToolboxPublicShareException(
        'Filebin returned incomplete upload metadata.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    final validated = _validateMetadata(
      binMetadata: binMetadata,
      fileMetadata: fileMetadata,
      expectedBin: bin,
      expectedName: remoteName,
      expectedBytes: payload.sizeBytes,
      expectedHash: digest.value,
    );
    final url = ToolboxPublicShareResponseParser.publicUrl(
      endpoint,
      providerName: 'Filebin',
      allowedHosts: const <String>['filebin.net'],
    );
    return ToolboxPublicShareResult(
      provider: info.id,
      url: url,
      name: payload.fileName,
      sizeBytes: payload.sizeBytes,
      expiry: validated.expiry,
      hash: validated.sha256,
    );
  }

  ({String sha256, String expiry}) _validateMetadata({
    required Map<String, Object?> binMetadata,
    required Map<String, Object?> fileMetadata,
    required String expectedBin,
    required String expectedName,
    required int expectedBytes,
    required String? expectedHash,
  }) {
    final returnedBin = binMetadata['id']?.toString().trim();
    final returnedName = fileMetadata['filename']?.toString().trim();
    final returnedBytes = ToolboxPublicShareResponseParser.integer(
      fileMetadata['bytes'],
    );
    final sha256 =
        fileMetadata['sha256']?.toString().trim().toLowerCase() ?? '';
    final expiry = binMetadata['expired_at']?.toString().trim() ?? '';
    final expiryInstant = DateTime.tryParse(expiry);
    if (returnedBin != expectedBin ||
        returnedName != expectedName ||
        returnedBytes != expectedBytes ||
        !_sha256Pattern.hasMatch(sha256) ||
        expiryInstant == null ||
        !expiryInstant.isUtc ||
        !expiryInstant.isAfter(DateTime.now()) ||
        sha256 != expectedHash) {
      throw const ToolboxPublicShareException(
        'Filebin returned mismatched uploaded-file metadata.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    return (sha256: sha256, expiry: expiry);
  }
}

final class _UploadDigest implements Sink<crypto.Digest> {
  String? value;

  Stream<List<int>> track(Stream<List<int>> source) async* {
    final input = crypto.sha256.startChunkedConversion(this);
    try {
      await for (final chunk in source) {
        input.add(chunk);
        yield chunk;
      }
    } finally {
      input.close();
    }
  }

  @override
  void add(crypto.Digest digest) => value = digest.toString();
  @override
  void close() {}
}
