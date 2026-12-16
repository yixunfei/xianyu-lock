import 'package:file_picker/file_picker.dart';

import 'public_space_upload_source_web.dart'
    if (dart.library.io) 'public_space_upload_source_io.dart'
    as implementation;
import 'public_space_upload_source_models.dart';

Future<ToolboxPublicSpaceUploadSource> createPublicSpaceUploadSource(
  PlatformFile file,
) => implementation.createPublicSpaceUploadSource(file);
