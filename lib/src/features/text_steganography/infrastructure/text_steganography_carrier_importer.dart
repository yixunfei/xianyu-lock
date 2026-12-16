import 'dart:io';

import '../application/text_steganography_ports.dart';
import '../domain/text_steganography_application_models.dart';
import 'text_steganography_carrier_parser.dart';

final class StreamingTextSteganographyCarrierImporter
    implements TextSteganographyCarrierImporter {
  const StreamingTextSteganographyCarrierImporter();

  static const int _chunkBytes = 64 * 1024;

  @override
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    _validateRequest(request);
    RandomAccessFile? handle;
    Object? primaryError;
    StackTrace? primaryStackTrace;
    try {
      cancellation.throwIfCancelled();
      handle = await File(request.path).open();
      final initialLength = await handle.length();
      if (initialLength != request.declaredBytes) {
        throw const TextSteganographyCarrierImportException(
          TextSteganographyCarrierImportErrorCode.fileChanged,
        );
      }
      final parser = TextSteganographyCarrierParser(
        maximumSourceBytes: request.poolBudget.maximumSourceBytes,
        maximumEntries: request.poolBudget.maximumEntries,
      );
      var total = 0;
      while (true) {
        cancellation.throwIfCancelled();
        final chunk = await handle.read(_chunkBytes);
        if (chunk.isEmpty) {
          break;
        }
        total += chunk.length;
        if (total > request.declaredBytes ||
            total > request.poolBudget.maximumSourceBytes) {
          throw const TextSteganographyCarrierImportException(
            TextSteganographyCarrierImportErrorCode.fileChanged,
          );
        }
        parser.add(chunk);
      }
      cancellation.throwIfCancelled();
      if (total != request.declaredBytes ||
          await handle.length() != request.declaredBytes) {
        throw const TextSteganographyCarrierImportException(
          TextSteganographyCarrierImportErrorCode.fileChanged,
        );
      }
      final parsed = parser.finish();
      return TextSteganographyCarrierBatch(
        carriers: parsed.carriers,
        displayName: request.displayName,
        sourceBytes: parsed.sourceBytes,
        poolBudget: request.poolBudget,
        oversizedCarrierCount: parsed.oversizedCarrierCount,
        adjustments: parsed.adjustments,
      );
    } on TextSteganographyCarrierImportException catch (error, stackTrace) {
      primaryError = error;
      primaryStackTrace = stackTrace;
      rethrow;
    } on FormatException catch (error, stackTrace) {
      primaryError = error;
      primaryStackTrace = stackTrace;
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.malformedUtf8,
      );
    } on FileSystemException catch (error, stackTrace) {
      primaryError = error;
      primaryStackTrace = stackTrace;
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.invalidFile,
      );
    } finally {
      try {
        await handle?.close();
      } on Object {
        if (primaryError == null) {
          Error.throwWithStackTrace(
            const TextSteganographyCarrierImportException(
              TextSteganographyCarrierImportErrorCode.invalidFile,
            ),
            primaryStackTrace ?? StackTrace.current,
          );
        }
      }
    }
  }

  void _validateRequest(TextSteganographyCarrierImportRequest request) {
    if (request.path.isEmpty ||
        request.displayName.isEmpty ||
        request.declaredBytes <= 0) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.invalidFile,
      );
    }
    if (request.declaredBytes > request.poolBudget.maximumSourceBytes) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.carrierLimit,
      );
    }
  }
}
