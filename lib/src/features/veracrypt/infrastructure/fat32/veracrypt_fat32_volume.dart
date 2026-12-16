import 'package:meta/meta.dart';

import 'veracrypt_fat32_access.dart';
import 'veracrypt_fat32_directory.dart';
import 'veracrypt_fat32_file_io.dart';
import 'veracrypt_fat_integrity.dart';
import 'veracrypt_fat32_mutation.dart';
import 'veracrypt_fat32_volume_base.dart';
import 'veracrypt_fat_management.dart';
import 'veracrypt_fat_directory_mutation.dart';
import 'veracrypt_fat_management_validation.dart';
import 'veracrypt_fat_mutation_primitives.dart';

class ToolboxVeraCryptFat32Volume extends VeraCryptFat32Access
    with
        VeraCryptFat32Directory,
        VeraCryptFatIntegrity,
        VeraCryptFat32FileIo,
        VeraCryptFatMutationPrimitives,
        VeraCryptFatDirectoryMutation,
        VeraCryptFatManagementValidation,
        VeraCryptFat32Mutation,
        VeraCryptFatManagement {
  @internal
  ToolboxVeraCryptFat32Volume.internal({
    required super.session,
    required super.fatType,
    required super.bytesPerSector,
    required super.sectorsPerCluster,
    required super.reservedSectorCount,
    required super.numFats,
    required super.sectorsPerFat,
    required super.rootEntryCount,
    required super.rootDirectorySectors,
    required super.rootCluster,
    required super.clusterCount,
    required super.bytesPerCluster,
    required super.veracryptFatSectorCacheBudgetBytes,
    required super.veracryptMaxFatSectorReadsPerOperation,
    required super.veracryptMaxExtentReadsPerOperation,
    required super.veracryptMaxExtentReadBytes,
  });

  static const int defaultFatSectorCacheBudgetBytes =
      VeraCryptFat32VolumeBase.defaultFatSectorCacheBudgetBytes;
  static const int defaultMaxFatSectorReadsPerOperation =
      VeraCryptFat32VolumeBase.defaultMaxFatSectorReadsPerOperation;
  static const int defaultMaxExtentReadsPerOperation =
      VeraCryptFat32VolumeBase.defaultMaxExtentReadsPerOperation;
  static const int defaultMaxExtentReadBytes =
      VeraCryptFat32VolumeBase.defaultMaxExtentReadBytes;
}
