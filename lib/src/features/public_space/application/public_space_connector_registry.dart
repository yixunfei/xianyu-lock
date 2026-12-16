import '../domain/public_space_download_models.dart';
import '../domain/public_space_models.dart';
import 'public_space_connector.dart';

final class ToolboxPublicSpaceResolvedDownload {
  const ToolboxPublicSpaceResolvedDownload({
    required this.connector,
    required this.target,
  });

  final ToolboxPublicSpaceDownloadConnector connector;
  final ToolboxPublicSpaceDownloadTarget target;
}

final class ToolboxPublicSpaceConnectorRegistry {
  ToolboxPublicSpaceConnectorRegistry(
    Iterable<ToolboxPublicSpaceConnector> connectors,
  ) : connectors = List<ToolboxPublicSpaceConnector>.unmodifiable(connectors) {
    _validateConnectors(this.connectors);
  }

  final List<ToolboxPublicSpaceConnector> connectors;

  List<ToolboxPublicSpaceUploadConnector> get uploadConnectors =>
      List<ToolboxPublicSpaceUploadConnector>.unmodifiable(
        connectors.whereType<ToolboxPublicSpaceUploadConnector>(),
      );

  List<ToolboxPublicSpaceDownloadConnector> get downloadConnectors =>
      List<ToolboxPublicSpaceDownloadConnector>.unmodifiable(
        connectors.whereType<ToolboxPublicSpaceDownloadConnector>(),
      );

  ToolboxPublicSpaceUploadConnector uploadConnector(
    ToolboxPublicShareProviderId id,
  ) {
    return uploadConnectors.firstWhere(
      (connector) => connector.info.id == id,
      orElse: () => throw ArgumentError.value(id, 'connectorId'),
    );
  }

  ToolboxPublicSpaceResolvedDownload? resolveDownload(Uri uri) {
    ToolboxPublicSpaceResolvedDownload? resolved;
    for (final connector in downloadConnectors) {
      final target = connector.resolveDownloadTarget(uri);
      if (target == null) {
        continue;
      }
      if (target.connectorId != connector.info.id) {
        throw StateError('Public-space connector returned a mismatched ID.');
      }
      if (resolved != null) {
        throw StateError('Multiple public-space connectors accepted one URL.');
      }
      resolved = ToolboxPublicSpaceResolvedDownload(
        connector: connector,
        target: target,
      );
    }
    return resolved;
  }

  static void _validateConnectors(
    List<ToolboxPublicSpaceConnector> connectors,
  ) {
    if (connectors.isEmpty) {
      throw ArgumentError.value(connectors, 'connectors');
    }
    final ids = <String>{};
    for (final connector in connectors) {
      final id = connector.info.id.value;
      if (!RegExp(r'^[A-Za-z0-9._-]{1,64}$').hasMatch(id) || !ids.add(id)) {
        throw ArgumentError.value(id, 'connectorId');
      }
      if (connector.info.maxDownloadBytes <= 0) {
        throw ArgumentError.value(
          connector.info.maxDownloadBytes,
          'maxDownloadBytes',
        );
      }
    }
  }
}
