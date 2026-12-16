import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../../../core/crypto/strict_utf8_validation.dart';
import '../application/text_steganography_ports.dart';
import '../domain/text_steganography_application_models.dart';
import 'text_steganography_carrier_parser.dart';

final class BoundedTextSteganographyCarrierTextImporter
    implements TextSteganographyCarrierTextImporter {
  const BoundedTextSteganographyCarrierTextImporter();

  static const int _chunkBytes = 64 * 1024;

  @override
  Future<TextSteganographyCarrierBatch> read(
    TextSteganographyCarrierTextImportRequest request, {
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    if (request.displayName.isEmpty || request.text.isEmpty) {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.emptyCarrier,
      );
    }
    cancellation.throwIfCancelled();
    try {
      StrictUtf8Validation.encodedLength(
        request.text,
        maximumBytes: request.poolBudget.maximumSourceBytes,
      );
    } on StrictUtf8ResourceLimitException {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.carrierLimit,
      );
    } on MalformedUtf16Exception {
      throw const TextSteganographyCarrierImportException(
        TextSteganographyCarrierImportErrorCode.malformedUtf8,
      );
    }
    final parser = TextSteganographyCarrierParser(
      maximumSourceBytes: request.poolBudget.maximumSourceBytes,
      maximumEntries: request.poolBudget.maximumEntries,
    );
    for (var offset = 0; offset < request.text.length;) {
      cancellation.throwIfCancelled();
      var end = offset + _chunkBytes;
      if (end > request.text.length) {
        end = request.text.length;
      }
      // Keep UTF-16 surrogate pairs together before encoding this chunk.
      if (end < request.text.length &&
          request.text.codeUnitAt(end) >= 0xdc00 &&
          request.text.codeUnitAt(end) <= 0xdfff) {
        end -= 1;
      }
      parser.add(
        Uint8List.fromList(utf8.encode(request.text.substring(offset, end))),
      );
      offset = end;
      await Future<void>.delayed(Duration.zero);
    }
    cancellation.throwIfCancelled();
    final parsed = parser.finish();
    return TextSteganographyCarrierBatch(
      carriers: parsed.carriers,
      displayName: request.displayName,
      sourceBytes: parsed.sourceBytes,
      poolBudget: request.poolBudget,
      oversizedCarrierCount: parsed.oversizedCarrierCount,
      adjustments: parsed.adjustments,
    );
  }
}
