import 'dart:convert';
import 'dart:io';

import '../../../core/crypto/strict_utf8_validation.dart';
import '../application/text_steganography_output_port.dart';
import '../domain/text_steganography_application_models.dart';
import '../domain/text_steganography_models.dart';

final class TextSteganographyFileOutputWriter
    implements TextSteganographyPublicOutputWriter {
  const TextSteganographyFileOutputWriter({required this.choosePath});

  final Future<String?> Function() choosePath;

  @override
  Future<String?> save(
    List<String> carriers, {
    TextSteganographyCarrierPoolBudget poolBudget =
        TextSteganographyCarrierPoolBudget.defaultBudget,
  }) async {
    _validateCarriers(carriers, poolBudget);
    final path = await choosePath();
    if (path == null || path.trim().isEmpty) {
      return null;
    }
    final target = File(path).absolute;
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
    final pending = File('${target.path}.cvt-pending');
    if (await FileSystemEntity.type(pending.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.invalidFile,
      );
    }
    var committed = false;
    try {
      await pending.create(exclusive: true);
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
          if (written > poolBudget.maximumSourceBytes - bytes.length) {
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
            written > poolBudget.maximumSourceBytes ||
            await output.length() != written) {
          throw const TextSteganographyCarrierImportException(
            TextSteganographyCarrierImportErrorCode.invalidFile,
          );
        }
      } finally {
        await output.close();
      }
      await pending.rename(target.path);
      committed = true;
      return target.path;
    } on TextSteganographyCarrierImportException {
      rethrow;
    } on FileSystemException {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.invalidFile,
      );
    } finally {
      if (!committed) {
        try {
          await pending.delete();
        } on Object {
          // The pending leaf is explicit and adjacent to the selected target.
        }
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
