import 'package:path/path.dart' as path;

import '../../../core/encoding/published_file_name.dart';
import '../../../services/toolbox_crypto_file_store.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_steganography_service.dart';
import '../../shared/crypto_picker/crypto_save_support.dart'
    show cryptoPickerWritesSaveBytes;

/// Validate the original leaf once, then budget each generated name separately.
final class SteganographyExportName {
  factory SteganographyExportName(String sourceName, {String suffix = ''}) {
    ToolboxCryptoService.validateKeyFileNameResource(sourceName);
    final stem = path.basenameWithoutExtension(sourceName).trim();
    return SteganographyExportName._(
      stem.isEmpty ? 'stego_media' : stem,
      suffix,
    );
  }

  const SteganographyExportName._(this._stem, this._suffix);

  final String _stem;
  final String _suffix;

  static String carrierExtension(
    String? extension,
    ToolboxSteganographyMediaKind kind,
  ) =>
      ToolboxSteganographyService.cleanExtension(extension) ??
      switch (kind) {
        ToolboxSteganographyMediaKind.image => 'png',
        ToolboxSteganographyMediaKind.audio => 'wav',
        ToolboxSteganographyMediaKind.video => 'mp4',
      };

  static const _fallbackLimit =
      ToolboxCryptoTransactionalFileWriter.maximumUniquePreferredLeafUtf8Bytes;
  static const _leafLimit = ToolboxCryptoService.maxKeyFileNameUtf8Bytes;

  // Desktop byte saves reserve room for the writer's temporary sibling.
  static int get _byteSaveLimit => cryptoPickerWritesSaveBytes
      ? _leafLimit
      : ToolboxCryptoTransactionalFileWriter.maximumTargetLeafUtf8Bytes;

  String suggested(String extension, {bool fileBacked = false}) =>
      fitPublishedFileName(
        '$_stem.$extension',
        suffix: _suffix,
        maxBytes: fileBacked ? _leafLimit : _byteSaveLimit,
      );

  String timestampedFallback(
    String extension, {
    bool fileBacked = false,
    bool includePurpose = false,
  }) {
    final timestamp = DateTime.now().millisecondsSinceEpoch;
    return fitPublishedFileName(
      '$_stem.$extension',
      suffix: '${includePurpose ? _suffix : ''}_$timestamp',
      maxBytes: fileBacked ? _leafLimit : _fallbackLimit,
    );
  }

  String fingerprint({bool fallback = false}) => fitPublishedFileName(
    '$_stem.cvtfp',
    suffix: '${_suffix}_fingerprint',
    maxBytes: fallback ? _fallbackLimit : _byteSaveLimit,
  );
}
