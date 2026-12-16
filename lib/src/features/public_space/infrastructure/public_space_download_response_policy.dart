import '../domain/public_space_download_models.dart';

void validatePublicSpaceDownloadPayloadMetadata({
  required String? contentEncoding,
  required String? contentRange,
  required int contentLength,
  required int maximumBytes,
}) {
  if (maximumBytes <= 0 || contentLength < -1) {
    throw ArgumentError('Invalid public-space response constraints.');
  }
  final normalizedEncoding = contentEncoding?.trim().toLowerCase();
  if (normalizedEncoding != null &&
      normalizedEncoding.isNotEmpty &&
      normalizedEncoding != 'identity') {
    throw _invalidResponse('Compressed public-space files are rejected.');
  }
  if (contentRange != null) {
    throw _invalidResponse(
      'Partial-content public-space responses are rejected.',
    );
  }
  if (contentLength > maximumBytes) {
    throw ToolboxPublicSpaceDownloadException(
      'The public-space file exceeds the download limit.',
      kind: ToolboxPublicSpaceDownloadFailureKind.downloadLimit,
    );
  }
}

ToolboxPublicSpaceDownloadException _invalidResponse(String message) =>
    ToolboxPublicSpaceDownloadException(
      message,
      kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
    );
