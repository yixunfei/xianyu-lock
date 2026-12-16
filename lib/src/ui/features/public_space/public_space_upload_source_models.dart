import '../../../features/public_space/public_space.dart';

abstract interface class ToolboxPublicSpaceUploadSource {
  String get fileName;

  int get sizeBytes;

  ToolboxPublicSharePayload createPayload();
}
