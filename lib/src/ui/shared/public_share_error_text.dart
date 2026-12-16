import 'package:flutter/widgets.dart';

import '../../features/public_space/public_space.dart';
import 'crypto_tool_widgets.dart';

String publicShareFriendlyErrorText(BuildContext context, Object error) {
  if (error case ToolboxPublicShareException(:final kind)) {
    final key = switch (kind) {
      ToolboxPublicShareFailureKind.invalidPayload =>
        'toolbox.crypto.public_share.error_invalid_payload',
      ToolboxPublicShareFailureKind.uploadLimit =>
        'toolbox.crypto.public_share.error_upload_limit',
      ToolboxPublicShareFailureKind.sourceChanged =>
        'toolbox.crypto.public_share.error_source_changed',
      ToolboxPublicShareFailureKind.transport =>
        'toolbox.crypto.public_share.error_transport',
      ToolboxPublicShareFailureKind.rejected =>
        'toolbox.crypto.public_share.error_rejected',
      ToolboxPublicShareFailureKind.invalidResponse =>
        'toolbox.crypto.public_share.error_invalid_response',
      ToolboxPublicShareFailureKind.unknown =>
        'toolbox.crypto.error.operation_failed_redacted',
    };
    return cryptoToolText(context, key);
  }
  return cryptoToolText(
    context,
    'toolbox.crypto.error.operation_failed_redacted',
  );
}

String publicSpaceUploadDetailedErrorText(BuildContext context, Object error) {
  final summary = publicShareFriendlyErrorText(context, error);
  final details = switch (error) {
    ToolboxPublicShareException(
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
      stage: 'upload',
    ),
  };
  return details == null ? summary : '$summary\n\n$details';
}

String? _httpStatusDetails(int? statusCode) =>
    statusCode == null ? null : 'httpStatus=$statusCode';
