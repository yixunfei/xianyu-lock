import 'dart:math' as math;

import '../domain/public_space_download_models.dart';
import '../domain/public_space_models.dart';
import 'public_space_connector_registry.dart';
import 'public_space_download_ports.dart';

final class ToolboxPublicSpaceDownloadService {
  const ToolboxPublicSpaceDownloadService({
    required this.registry,
    required this.gateway,
  });

  final ToolboxPublicSpaceConnectorRegistry registry;
  final ToolboxPublicSpaceDownloadGateway gateway;

  bool get isSupported => gateway.isSupported;

  bool get requiresExplicitSavePath => gateway.requiresExplicitSavePath;

  ToolboxPublicShareProviderInfo resolveProviderInfo(String url) {
    return _resolveValidatedDownload(url).connector.info;
  }

  Future<ToolboxPublicSpaceDownloadResult> download({
    required String url,
    String? expectedSha256,
    int? maximumBytes,
    ToolboxPublicShareCancellationToken? cancellationToken,
    ToolboxPublicSpaceProgressCallback? onProgress,
  }) {
    if (!gateway.isSupported) {
      throw const ToolboxPublicSpaceDownloadException(
        'Public-space downloads are not supported on this platform.',
        kind: ToolboxPublicSpaceDownloadFailureKind.unsupportedPlatform,
      );
    }
    final resolved = _resolveValidatedDownload(url);
    final bounded = _applyCallerDownloadLimit(resolved, maximumBytes);
    final normalizedHash = _validatedExpectedSha256(expectedSha256);
    return gateway.download(
      resolved: bounded,
      expectedSha256: normalizedHash,
      cancellationToken:
          cancellationToken ?? ToolboxPublicShareCancellationToken(),
      onProgress: onProgress,
    );
  }

  static ToolboxPublicSpaceResolvedDownload _applyCallerDownloadLimit(
    ToolboxPublicSpaceResolvedDownload resolved,
    int? maximumBytes,
  ) {
    if (maximumBytes == null) {
      return resolved;
    }
    if (maximumBytes <= 0) {
      throw ArgumentError.value(maximumBytes, 'maximumBytes');
    }
    final target = resolved.target;
    final effectiveMaximum = math.min(target.maxBytes, maximumBytes);
    return ToolboxPublicSpaceResolvedDownload(
      connector: resolved.connector,
      target: ToolboxPublicSpaceDownloadTarget(
        connectorId: target.connectorId,
        uri: target.uri,
        suggestedFileName: target.suggestedFileName,
        maxBytes: effectiveMaximum,
        networkScope: target.networkScope,
        credentialHeaders: target.credentialHeaders,
        retainCredentialHeadersOnSameOriginRedirect:
            target.retainCredentialHeadersOnSameOriginRedirect,
      ),
    );
  }

  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    String? selectedPath,
    ToolboxPublicShareCancellationToken? cancellationToken,
  }) {
    return gateway.export(
      download: download,
      selectedPath: selectedPath,
      cancellationToken:
          cancellationToken ?? ToolboxPublicShareCancellationToken(),
    );
  }

  Future<void> discard(ToolboxPublicSpaceDownloadResult download) =>
      gateway.discard(download);

  ToolboxPublicSpaceResolvedDownload _resolveValidatedDownload(String url) {
    final uri = _validatedInitialUri(url);
    final resolved = registry.resolveDownload(uri);
    if (resolved == null) {
      throw const ToolboxPublicSpaceDownloadException(
        'The URL is not handled by a configured public-space connector.',
        kind: ToolboxPublicSpaceDownloadFailureKind.unsupportedConnector,
      );
    }
    _validateResolvedTarget(resolved);
    return resolved;
  }

  static Uri _validatedInitialUri(String raw) {
    final bounded = raw.trim();
    if (raw.length > 4096 || bounded.isEmpty || !_isVisibleAscii(bounded)) {
      throw const ToolboxPublicSpaceDownloadException(
        'Public-space URL is invalid.',
        kind: ToolboxPublicSpaceDownloadFailureKind.invalidUrl,
      );
    }
    final uri = Uri.tryParse(bounded);
    if (uri == null ||
        uri.scheme != 'https' ||
        uri.host.isEmpty ||
        uri.userInfo.isNotEmpty ||
        uri.fragment.isNotEmpty) {
      throw const ToolboxPublicSpaceDownloadException(
        'Public-space URL is invalid.',
        kind: ToolboxPublicSpaceDownloadFailureKind.invalidUrl,
      );
    }
    return uri;
  }

  static bool _isVisibleAscii(String value) {
    for (var index = 0; index < value.length; index += 1) {
      final unit = value.codeUnitAt(index);
      if (unit < 0x21 || unit > 0x7e) {
        return false;
      }
    }
    return true;
  }

  static String? _validatedExpectedSha256(String? raw) {
    final normalized = raw?.trim().toLowerCase() ?? '';
    if (normalized.isEmpty) {
      return null;
    }
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(normalized)) {
      throw const ToolboxPublicSpaceDownloadException(
        'Expected SHA-256 is invalid.',
        kind: ToolboxPublicSpaceDownloadFailureKind.integrityMismatch,
      );
    }
    return normalized;
  }

  static void _validateResolvedTarget(
    ToolboxPublicSpaceResolvedDownload resolved,
  ) {
    final target = resolved.target;
    final info = resolved.connector.info;
    final targetUrl = target.uri.toString();
    if (target.maxBytes <= 0 ||
        target.maxBytes > info.maxDownloadBytes ||
        targetUrl.length > 4096 ||
        !_isVisibleAscii(targetUrl) ||
        target.uri.scheme != 'https' ||
        target.uri.host.isEmpty ||
        target.uri.userInfo.isNotEmpty ||
        target.uri.fragment.isNotEmpty ||
        target.suggestedFileName.isEmpty ||
        target.suggestedFileName.length > 255 ||
        (target.networkScope ==
                ToolboxPublicSpaceNetworkScope.configuredPrivateEndpoint &&
            info.visibility !=
                ToolboxPublicSpaceVisibility.privateAuthenticated)) {
      throw StateError('Public-space connector returned an invalid target.');
    }
    if ((target.credentialHeaders.isNotEmpty ||
            target.retainCredentialHeadersOnSameOriginRedirect) &&
        info.visibility != ToolboxPublicSpaceVisibility.privateAuthenticated) {
      throw StateError(
        'Anonymous public-space connectors cannot attach credentials.',
      );
    }
    _validateCredentialHeaders(target.credentialHeaders);
  }

  static void _validateCredentialHeaders(Map<String, String> headers) {
    const forbidden = <String>{
      'accept-encoding',
      'connection',
      'content-length',
      'cookie',
      'expect',
      'host',
      'http2-settings',
      'keep-alive',
      'proxy-authorization',
      'proxy-connection',
      'te',
      'trailer',
      'transfer-encoding',
      'upgrade',
    };
    if (headers.length > 32) {
      throw StateError('Public-space connector returned too many headers.');
    }
    final normalizedNames = <String>{};
    for (final entry in headers.entries) {
      final rawName = entry.key;
      final name = rawName.toLowerCase();
      final value = entry.value;
      if (!RegExp(
            r"^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$",
            caseSensitive: false,
          ).hasMatch(rawName) ||
          !normalizedNames.add(name) ||
          forbidden.contains(name) ||
          value.length > 4096 ||
          !_isSafeCredentialHeaderValue(value)) {
        throw StateError('Public-space connector returned an unsafe header.');
      }
    }
  }

  static bool _isSafeCredentialHeaderValue(String value) {
    for (var index = 0; index < value.length; index += 1) {
      final unit = value.codeUnitAt(index);
      if (unit < 0x20 || unit > 0x7e) {
        return false;
      }
    }
    return true;
  }
}
