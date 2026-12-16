import 'veracrypt_fat32_entries.dart';

class ToolboxVeraCryptFat32FileWriteResult {
  const ToolboxVeraCryptFat32FileWriteResult({
    required this.entry,
    required this.bytesWritten,
    required this.clustersTouched,
  });

  final ToolboxVeraCryptFat32Entry entry;
  final int bytesWritten;
  final int clustersTouched;
}

enum ToolboxVeraCryptFat32ErrorCode {
  missingBootSector,
  notFat32,
  implausibleBpb,
  fatChainTooLong,
  fatChainCycle,
  badCluster,
  clusterOutOfRange,
  directoryTooLarge,
  readOnly,
  entryLocationUnavailable,
  insufficientSpace,
  entryChanged,
  invalidName,
  nameConflict,
  directoryFull,
  directoryNotEmpty,
  sourceChanged,
  invalidMove,
  unsupportedMutation,
  commitIndeterminate,
  ioFailure,
}

class ToolboxVeraCryptFat32Exception implements Exception {
  const ToolboxVeraCryptFat32Exception(this.code, [this.message]);

  final ToolboxVeraCryptFat32ErrorCode code;
  final String? message;

  String get noteKey {
    return switch (code) {
      ToolboxVeraCryptFat32ErrorCode.missingBootSector =>
        'toolbox.crypto.veracrypt.fs.note.missing_boot_sector',
      ToolboxVeraCryptFat32ErrorCode.notFat32 =>
        'toolbox.crypto.veracrypt.fs.note.not_fat32',
      ToolboxVeraCryptFat32ErrorCode.implausibleBpb =>
        'toolbox.crypto.veracrypt.fs.note.implausible_bpb',
      ToolboxVeraCryptFat32ErrorCode.fatChainTooLong =>
        'toolbox.crypto.veracrypt.fs.note.fat_chain_too_long',
      ToolboxVeraCryptFat32ErrorCode.fatChainCycle =>
        'toolbox.crypto.veracrypt.fs.note.fat_chain_cycle',
      ToolboxVeraCryptFat32ErrorCode.badCluster =>
        'toolbox.crypto.veracrypt.fs.note.bad_cluster',
      ToolboxVeraCryptFat32ErrorCode.clusterOutOfRange =>
        'toolbox.crypto.veracrypt.fs.note.cluster_out_of_range',
      ToolboxVeraCryptFat32ErrorCode.directoryTooLarge =>
        'toolbox.crypto.veracrypt.fs.note.directory_too_large',
      ToolboxVeraCryptFat32ErrorCode.readOnly =>
        'toolbox.crypto.veracrypt.fs.note.read_only',
      ToolboxVeraCryptFat32ErrorCode.entryLocationUnavailable =>
        'toolbox.crypto.veracrypt.fs.note.entry_location_unavailable',
      ToolboxVeraCryptFat32ErrorCode.insufficientSpace =>
        'toolbox.crypto.veracrypt.fs.note.insufficient_space',
      ToolboxVeraCryptFat32ErrorCode.entryChanged =>
        'toolbox.crypto.veracrypt.fs.note.entry_changed',
      ToolboxVeraCryptFat32ErrorCode.invalidName =>
        'toolbox.crypto.veracrypt.fs.note.invalid_name',
      ToolboxVeraCryptFat32ErrorCode.nameConflict =>
        'toolbox.crypto.veracrypt.fs.note.name_conflict',
      ToolboxVeraCryptFat32ErrorCode.directoryFull =>
        'toolbox.crypto.veracrypt.fs.note.directory_full',
      ToolboxVeraCryptFat32ErrorCode.directoryNotEmpty =>
        'toolbox.crypto.veracrypt.fs.note.directory_not_empty',
      ToolboxVeraCryptFat32ErrorCode.sourceChanged =>
        'toolbox.crypto.veracrypt.fs.note.source_changed',
      ToolboxVeraCryptFat32ErrorCode.invalidMove =>
        'toolbox.crypto.veracrypt.fs.note.invalid_move',
      ToolboxVeraCryptFat32ErrorCode.unsupportedMutation =>
        'toolbox.crypto.veracrypt.fs.note.unsupported_mutation',
      ToolboxVeraCryptFat32ErrorCode.commitIndeterminate =>
        'toolbox.crypto.veracrypt.fs.note.commit_indeterminate',
      ToolboxVeraCryptFat32ErrorCode.ioFailure =>
        'toolbox.crypto.veracrypt.fs.note.io_failure',
    };
  }

  @override
  String toString() => 'ToolboxVeraCryptFat32Exception($code)';
}
