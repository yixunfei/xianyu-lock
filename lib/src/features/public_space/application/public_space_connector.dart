import 'package:http/http.dart' as http;

import '../domain/public_space_download_models.dart';
import '../domain/public_space_models.dart';

abstract interface class ToolboxPublicSpaceConnector {
  ToolboxPublicShareProviderInfo get info;
}

abstract interface class ToolboxPublicSpaceUploadConnector
    implements ToolboxPublicSpaceConnector {
  Future<ToolboxPublicShareResult> upload({
    required ToolboxPublicSharePayload payload,
    http.Client? client,
    ToolboxPublicShareCancellationToken? cancellationToken,
  });
}

abstract interface class ToolboxPublicSpaceDownloadConnector
    implements ToolboxPublicSpaceConnector {
  ToolboxPublicSpaceDownloadTarget? resolveDownloadTarget(Uri uri);

  bool allowsRedirect({
    required ToolboxPublicSpaceDownloadTarget target,
    required Uri source,
    required Uri destination,
    required int redirectCount,
  });
}
