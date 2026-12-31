import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as path;

import '../../../core/crypto/strict_utf8_validation.dart';
import '../../../core/io/publish_new_file.dart';
import '../application/text_steganography_output_port.dart';
import '../domain/text_steganography_application_models.dart';
import '../domain/text_steganography_models.dart';

final class TextSteganographyFileOutputWriter
    implements TextSteganographyPublicOutputWriter {
  const TextSteganographyFileOutputWriter({
    required this.choosePath,
    this.beforeCommitForTesting,
  });

  final Future<String?> Function() choosePath;
  final Future<void> Function()? beforeCommitForTesting;

  @override
  Future<String?> save(
    List<String> carriers, {
    TextSteganographyCarrierPoolBudget poolBudget =
        TextSteganographyCarrierPoolBudget.defaultBudget,
  }) async {
    _validateCarriers(carriers, poolBudget);
    final selectedPath = await choosePath();
    if (selectedPath == null || selectedPath.trim().isEmpty) {
      return null;
    }
    final target = File(selectedPath).absolute;
    final type = await FileSystemEntity.type(target.path, followLinks: false);
    if (type != FileSystemEntityType.notFound) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.invalidFile,
      );
    }
    final parentType = await FileSystemEntity.type(
      target.parent.path,
      followLinks: false,
    );
    if (parentType != FileSystemEntityType.directory) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.invalidFile,
      );
    }
    // A previous interrupted save may still own <target>.cvt-pending.
    // Keep each attempt independent, even when two saves choose the same name.
    Directory? staging;
    File? uncommitted;
    try {
      staging = await target.parent.createTemp('.cvt-text-');
      final pending = await File(path.join(staging.path, 'output.cvt-pending'))
          .create(exclusive: true);
      uncommitted = pending;
      if (await FileSystemEntity.type(pending.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const TextSteganographyCarrierImportException(
          TextSteganographyCarrierImportErrorCode.invalidFile,
        );
      }
      final output = await pending.open(mode: FileMode.append);
      try {
        var written = 0;
        for (var index = 0; index < carriers.length; index += 1) {
          final bytes = utf8.encode(carriers[index]);
          if (written > poolBudget.maximumOutputBytes - bytes.length) {
            throw const TextSteganographyCarrierImportException(
              TextSteganographyCarrierImportErrorCode.carrierLimit,
            );
          }
          await output.writeFrom(bytes);
          written += bytes.length;
          if (index != carriers.length - 1) {
            await output.writeByte(0x0a);
            written += 1;
          }
        }
        await output.flush();
        if (written <= 0 ||
            written > poolBudget.maximumOutputBytes ||
            await output.length() != written) {
          throw const TextSteganographyCarrierImportException(
            TextSteganographyCarrierImportErrorCode.invalidFile,
          );
        }
      } finally {
        await output.close();
      }
      final beforeCommit = beforeCommitForTesting;
      if (beforeCommit != null) await beforeCommit();
      publishNewFile(pending, target);
      uncommitted = null;
      return target.path;
    } on TextSteganographyCarrierImportException {
      rethrow;
    } on FileSystemException {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.invalidFile,
      );
    } finally {
      try {
        await uncommitted?.delete();
        await staging?.delete();
      } on FileSystemException {
        // Never remove other files or change an already published result.
      }
    }
  }

  void _validateCarriers(
    List<String> carriers,
    TextSteganographyCarrierPoolBudget poolBudget,
  ) {
    if (carriers.isEmpty || carriers.length > poolBudget.maximumEntries) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.carrierLimit,
      );
    }
    for (final carrier in carriers) {
      try {
        final length = StrictUtf8Validation.encodedLength(carrier);
        if (length == 0) {
          throw const StrictUtf8ResourceLimitException();
        }
      } on Object {
        throw const TextSteganographyCarrierImportException(
          TextSteganographyCarrierImportErrorCode.carrierTooLarge,
        );
      }
    }
  }
}
