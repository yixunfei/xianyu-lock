import 'package:flutter/widgets.dart';

import '../../features/public_space/public_space.dart';
import 'crypto_tool_widgets.dart';

String publicSpaceDownloadFriendlyErrorText(
  BuildContext context,
  Object error,
) {
  if (error case ToolboxPublicSpaceDownloadException(:final kind)) {
    final key = switch (kind) {
      ToolboxPublicSpaceDownloadFailureKind.unsupportedPlatform =>
        'toolbox.crypto.public_space.error_unsupported_platform',
      ToolboxPublicSpaceDownloadFailureKind.invalidUrl =>
        'toolbox.crypto.public_space.error_invalid_url',
      ToolboxPublicSpaceDownloadFailureKind.unsupportedConnector =>
        'toolbox.crypto.public_space.error_unsupported_connector',
      ToolboxPublicSpaceDownloadFailureKind.privateAddress =>
        'toolbox.crypto.public_space.error_private_address',
      ToolboxPublicSpaceDownloadFailureKind.transport =>
        'toolbox.crypto.public_space.error_transport',
      ToolboxPublicSpaceDownloadFailureKind.invalidRedirect =>
        'toolbox.crypto.public_space.error_invalid_redirect',
      ToolboxPublicSpaceDownloadFailureKind.invalidResponse =>
        'toolbox.crypto.public_space.error_invalid_response',
      ToolboxPublicSpaceDownloadFailureKind.downloadLimit =>
        'toolbox.crypto.public_space.error_download_limit',
      ToolboxPublicSpaceDownloadFailureKind.integrityMismatch =>
        'toolbox.crypto.public_space.error_integrity',
      ToolboxPublicSpaceDownloadFailureKind.storage =>
        'toolbox.crypto.public_space.error_storage',
    };
    return cryptoToolText(context, key);
  }
  return cryptoToolText(
    context,
    'toolbox.crypto.error.operation_failed_redacted',
  );
}

String publicSpaceDownloadDetailedErrorText(
  BuildContext context,
  Object error,
) {
  final summary = publicSpaceDownloadFriendlyErrorText(context, error);
  final details = switch (error) {
    ToolboxPublicSpaceDownloadException(
      :final kind,
      :final statusCode,
      :final message,
      :final technicalDetails,
    ) =>
      ToolboxPublicSpaceErrorDetails.sanitize(
        <String>[
          'kind=${kind.name}',
          ?_httpStatusDetails(statusCode),
          'message=$message',
          ?technicalDetails,
        ].join('\n'),
      ),
    _ => ToolboxPublicSpaceErrorDetails.describeUnexpected(
      error,
      stage: 'download',
    ),
  };
  return details == null ? summary : '$summary\n\n$details';
}

String? _httpStatusDetails(int? statusCode) =>
    statusCode == null ? null : 'httpStatus=$statusCode';
