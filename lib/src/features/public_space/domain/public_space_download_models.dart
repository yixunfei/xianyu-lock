import 'public_space_models.dart';

enum ToolboxPublicSpaceNetworkScope {
  publicInternet,
  configuredPrivateEndpoint,
}

/// A caller requiring confirmed local disposal must treat this as an unknown
/// cleanup outcome, even when the original request was cancelled.
final class ToolboxPublicSpaceCleanupException implements Exception {
  const ToolboxPublicSpaceCleanupException();
}

enum ToolboxPublicSpaceDownloadFailureKind {
  unsupportedPlatform,
  invalidUrl,
  unsupportedConnector,
  privateAddress,
  transport,
  invalidRedirect,
  invalidResponse,
  downloadLimit,
  integrityMismatch,
  storage,
}

final class ToolboxPublicSpaceDownloadTarget {
  ToolboxPublicSpaceDownloadTarget({
    required this.connectorId,
    required this.uri,
    required this.suggestedFileName,
    required this.maxBytes,
    required this.networkScope,
    Map<String, String> credentialHeaders = const <String, String>{},
    this.retainCredentialHeadersOnSameOriginRedirect = false,
  }) : credentialHeaders = Map<String, String>.unmodifiable(credentialHeaders);

  final ToolboxPublicShareProviderId connectorId;
  final Uri uri;
  final String suggestedFileName;
  final int maxBytes;
  final ToolboxPublicSpaceNetworkScope networkScope;
  final Map<String, String> credentialHeaders;
  final bool retainCredentialHeadersOnSameOriginRedirect;
}

final class ToolboxPublicSpaceDownloadResult {
  const ToolboxPublicSpaceDownloadResult({
    required this.connectorId,
    required this.fileName,
    required this.path,
    required this.sizeBytes,
    required this.sha256,
  });

  final ToolboxPublicShareProviderId connectorId;
  final String fileName;
  final String path;
  final int sizeBytes;
  final String sha256;
}

final class ToolboxPublicSpaceDownloadProgress {
  const ToolboxPublicSpaceDownloadProgress({
    required this.receivedBytes,
    required this.totalBytes,
  });

  final int receivedBytes;
  final int? totalBytes;
}

class ToolboxPublicSpaceDownloadException implements Exception {
  const ToolboxPublicSpaceDownloadException(
    this.message, {
    required this.kind,
    this.statusCode,
    this.technicalDetails,
  });

  final String message;
  final ToolboxPublicSpaceDownloadFailureKind kind;
  final int? statusCode;
  final String? technicalDetails;

  @override
  String toString() => message;
}
