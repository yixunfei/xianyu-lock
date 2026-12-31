import 'package:http/http.dart' as http;

import '../../application/public_space_connector.dart';
import '../../domain/public_space_download_models.dart';
import '../../domain/public_space_limits.dart';
import '../../domain/public_space_models.dart';
import '../public_space_download_url_policy.dart';
import '../public_space_file_names.dart';
import '../public_space_http_support.dart';
import '../public_space_response_parser.dart';

final class ToolboxPublicSpaceUguuConnector
    implements
        ToolboxPublicSpaceUploadConnector,
        ToolboxPublicSpaceDownloadConnector {
  const ToolboxPublicSpaceUguuConnector();

  static final Uri endpoint = Uri.parse('https://uguu.se/upload');
  static final RegExp _hashPattern = RegExp(r'^[0-9a-f]{16}$');

  @override
  ToolboxPublicShareProviderInfo get info => ToolboxPublicShareProviderInfo(
    id: ToolboxPublicShareProviderId.uguu,
    labelKey: 'toolbox.crypto.public_share.provider_uguu',
    descriptionKey: 'toolbox.crypto.public_share.description_uguu',
    retentionPolicyKey: 'toolbox.crypto.public_share.retention_uguu',
    networkNoticeKey: 'toolbox.crypto.public_share.network_uguu',
    host: 'uguu.se',
    maxUploadBytes: ToolboxPublicShareLimits.maxUguuUploadBytes,
    maxDownloadBytes: ToolboxPublicShareLimits.maxUguuUploadBytes,
    expiryHint: '3h',
    website: Uri.parse('https://uguu.se'),
  );

  @override
  ToolboxPublicSpaceDownloadTarget? resolveDownloadTarget(Uri uri) {
    if (!publicSpaceMatchesInitialUrl(
      uri,
      host: 'uguu.se',
      pathSegments: 1,
      allowQuery: true,
      allowSubdomains: true,
    )) {
      return null;
    }
    return ToolboxPublicSpaceDownloadTarget(
      connectorId: info.id,
      uri: uri,
      suggestedFileName: ToolboxPublicShareFileNames.safeDownloadName(
        uri.pathSegments.single,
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
        publicSpaceIsSafeHttpsUri(destination, allowQuery: true) &&
        publicSpaceHostMatches(
          destination.host,
          'uguu.se',
          allowSubdomains: true,
        );
  }

  @override
  Future<ToolboxPublicShareResult> upload({
    required ToolboxPublicSharePayload payload,
    http.Client? client,
    ToolboxPublicShareCancellationToken? cancellationToken,
  }) async {
    final uploadPayload = ToolboxPublicShareFileNames.randomizedPayload(
      payload,
    );
    final body = await ToolboxPublicShareHttpSupport.sendMultipart(
      request: ToolboxPublicShareHttpSupport.multipartRequest(
        endpoint: endpoint,
        payload: uploadPayload,
        fileField: 'files[]',
        cancellationToken: cancellationToken,
      ),
      client: client,
      cancellationToken: cancellationToken,
    );
    final response = ToolboxPublicShareResponseParser.jsonMap(body, 'Uguu');
    if (!ToolboxPublicShareResponseParser.positiveSuccess(
      response['success'],
    )) {
      throw ToolboxPublicShareException(
        ToolboxPublicShareResponseParser.firstNonEmpty(<Object?>[
          response['description'],
          response['error'],
        ], fallback: 'Uguu rejected the upload.'),
        kind: ToolboxPublicShareFailureKind.rejected,
      );
    }
    final files = response['files'];
    if (files is! List || files.length != 1) {
      throw const ToolboxPublicShareException(
        'Uguu did not return exactly one uploaded file.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    final first = ToolboxPublicShareResponseParser.mapValue(files.first);
    if (first == null) {
      throw const ToolboxPublicShareException(
        'Uguu file metadata is invalid.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    final url = ToolboxPublicShareResponseParser.publicUrl(
      first['url'],
      providerName: 'Uguu',
      allowedHosts: const <String>['uguu.se'],
    );
    final returnedName = first['filename']?.toString().trim() ?? '';
    final returnedSize = ToolboxPublicShareResponseParser.integer(
      first['size'],
    );
    final returnedHash = first['hash']?.toString().trim().toLowerCase() ?? '';
    if (resolveDownloadTarget(url) == null ||
        url.pathSegments.single != returnedName ||
        returnedSize != payload.sizeBytes ||
        !_hashPattern.hasMatch(returnedHash)) {
      throw const ToolboxPublicShareException(
        'Uguu returned mismatched uploaded-file metadata.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    return ToolboxPublicShareResult(
      provider: info.id,
      url: url,
      name: payload.fileName,
      hash: returnedHash,
      sizeBytes: returnedSize,
      expiry: info.expiryHint,
    );
  }
}
