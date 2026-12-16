@Tags(<String>['slow'])
library;

import 'toolbox_veracrypt_service/dependencies.dart';
import 'toolbox_veracrypt_service/inspection_material_tests.dart';
import 'toolbox_veracrypt_service/header_unlock_tests.dart';
import 'toolbox_veracrypt_service/container_operation_tests.dart';
import 'toolbox_veracrypt_service/fat_session_tests.dart';
import 'toolbox_veracrypt_service/fat_file_io_tests.dart';
import 'toolbox_veracrypt_service/fat_validation_tests.dart';
import 'toolbox_veracrypt_service/fat_mutation_tests.dart';
import 'toolbox_veracrypt_service/fat_resize_mutation_tests.dart';
import 'toolbox_veracrypt_service/writable_volume_target_tests.dart';
import 'toolbox_veracrypt_service/workspace_tests.dart';

void main() {
  group('ToolboxVeraCryptService', () {
    final service = ToolboxVeraCryptService();
    registerVeraCryptInspectionMaterialTests(service);
    registerVeraCryptHeaderUnlockTests(service);
    registerVeraCryptContainerOperationTests(service);
    group('FAT browse session', () {
      registerVeraCryptFatSessionTests(service);
      registerVeraCryptFatFileIoTests(service);
      registerVeraCryptFatValidationTests(service);
      registerVeraCryptFatMutationTests(service);
      registerVeraCryptFatResizeMutationTests(service);
      registerVeraCryptWritableVolumeTargetTests(service);
      registerVeraCryptWorkspaceTests(service);
    });
  });
}
