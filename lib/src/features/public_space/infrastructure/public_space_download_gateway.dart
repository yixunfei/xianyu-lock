import '../application/public_space_download_ports.dart';
import 'public_space_download_gateway_stub.dart'
    if (dart.library.io) 'public_space_download_gateway_io.dart'
    as implementation;

ToolboxPublicSpaceDownloadGateway createToolboxPublicSpaceDownloadGateway({
  bool requireConfirmedCleanup = false,
}) => implementation.createToolboxPublicSpaceDownloadGateway(
  requireConfirmedCleanup: requireConfirmedCleanup,
);
