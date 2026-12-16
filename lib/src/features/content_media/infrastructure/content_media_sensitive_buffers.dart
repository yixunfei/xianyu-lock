import 'dart:typed_data';

import '../../../services/toolbox_content_media_codec_service.dart';

int clearContentMediaDetachedBuffersForTesting(
  Iterable<Uint8List?> buffers, {
  void Function(Uint8List bytes)? zeroFillForTesting,
}) {
  return clearContentMediaDetachedBuffers(
    buffers,
    zeroFillForTesting: zeroFillForTesting,
  );
}

int clearContentMediaDetachedBuffers(
  Iterable<Uint8List?> buffers, {
  void Function(Uint8List bytes)? zeroFillForTesting,
}) {
  var remainingBytes =
      ToolboxContentMediaSecureWiper.maxSynchronousZeroFillBytes;
  var zeroFillCalls = 0;
  final observedRanges = <Uint8List>[];
  for (final bytes in buffers) {
    if (bytes == null || bytes.isEmpty) {
      continue;
    }
    final alreadyObserved = observedRanges.any(
      (observed) =>
          identical(observed, bytes) ||
          ((identical(observed.buffer, bytes.buffer) ||
                  observed.buffer == bytes.buffer) &&
              observed.offsetInBytes == bytes.offsetInBytes &&
              observed.lengthInBytes == bytes.lengthInBytes),
    );
    if (alreadyObserved) {
      continue;
    }
    observedRanges.add(bytes);
    final result = ToolboxContentMediaSecureWiper.clearSmallBuffer(
      bytes,
      maximumBytes: remainingBytes,
      zeroFillForTesting: zeroFillForTesting,
    );
    if (result == ToolboxContentMediaHeapClearResult.cleared) {
      remainingBytes -= bytes.lengthInBytes;
      zeroFillCalls += 1;
    }
  }
  return zeroFillCalls;
}
