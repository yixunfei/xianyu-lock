import 'dart:collection';
import 'dart:typed_data';

import 'package:image/image.dart' as img;

import '../../../../core/security/sensitive_bytes.dart';

typedef SteganographyImageWipeObserver = void Function(img.Image image);
typedef SteganographyImageBufferWipeObserver = void Function(Uint8List bytes);

/// Best-effort lifecycle cleanup for application-owned decoded image buffers.
///
/// This covers every frame's primary [img.ImageData], palette, named extra
/// channel, and ICC profile buffer. Dart GC can retain moved or copied heap
/// data, so this reduces exposure but cannot promise strict zeroization.
final class SteganographyImageCarrierBufferWiper {
  const SteganographyImageCarrierBufferWiper({this.onImageWiped});

  final SteganographyImageWipeObserver? onImageWiped;

  void wipe(
    img.Image? image, {
    SteganographyImageBufferWipeObserver? onBufferWiped,
  }) {
    if (image == null) {
      return;
    }
    final visitedImages = HashSet<img.Image>.identity();
    final visitedBuffers = HashSet<ByteBuffer>.identity();
    for (final frame in _framesIncludingRoot(image)) {
      if (!visitedImages.add(frame)) {
        continue;
      }
      _wipeImageData(frame.data, visitedBuffers, onBufferWiped);
      for (final channel in frame.extraChannels?.values ?? <img.ImageData>[]) {
        _wipeImageData(channel, visitedBuffers, onBufferWiped);
      }
      _wipeBytes(frame.iccProfile?.data, visitedBuffers, onBufferWiped);
    }
    _notifyImageWiped(image);
  }

  /// Clears mutable metadata buffers before metadata references are detached.
  ///
  /// Primary pixel and palette buffers are excluded so a decoder that aliases
  /// an ancillary channel to its primary storage cannot corrupt the image that
  /// the caller still owns.
  void wipeMetadataBuffers(
    img.Image image, {
    SteganographyImageBufferWipeObserver? onBufferWiped,
  }) {
    final frames = _framesIncludingRoot(image);
    final primaryBuffers = HashSet<ByteBuffer>.identity();
    for (final frame in frames) {
      _rememberImageDataBuffers(frame.data, primaryBuffers);
    }
    final visitedBuffers = HashSet<ByteBuffer>.identity()
      ..addAll(primaryBuffers);
    for (final frame in frames) {
      for (final channel in frame.extraChannels?.values ?? <img.ImageData>[]) {
        _wipeImageData(channel, visitedBuffers, onBufferWiped);
      }
      _wipeBytes(frame.iccProfile?.data, visitedBuffers, onBufferWiped);
    }
  }

  List<img.Image> _framesIncludingRoot(img.Image image) {
    if (image.frames.any((frame) => identical(frame, image))) {
      return image.frames;
    }
    return <img.Image>[image, ...image.frames];
  }

  void _rememberImageDataBuffers(img.ImageData? data, Set<ByteBuffer> buffers) {
    if (data == null) {
      return;
    }
    buffers.add(data.buffer);
    final palette = data.palette;
    if (palette != null) {
      buffers.add(palette.buffer);
    }
  }

  void _wipeImageData(
    img.ImageData? data,
    Set<ByteBuffer> visitedBuffers,
    SteganographyImageBufferWipeObserver? onBufferWiped,
  ) {
    if (data == null) {
      return;
    }
    _wipeBuffer(data.buffer, visitedBuffers, onBufferWiped);
    final palette = data.palette;
    if (palette != null) {
      _wipeBuffer(palette.buffer, visitedBuffers, onBufferWiped);
    }
  }

  void _wipeBytes(
    Uint8List? bytes,
    Set<ByteBuffer> visitedBuffers,
    SteganographyImageBufferWipeObserver? onBufferWiped,
  ) {
    if (bytes == null) {
      return;
    }
    _wipeBuffer(bytes.buffer, visitedBuffers, onBufferWiped);
  }

  void _wipeBuffer(
    ByteBuffer buffer,
    Set<ByteBuffer> visitedBuffers,
    SteganographyImageBufferWipeObserver? onBufferWiped,
  ) {
    if (!visitedBuffers.add(buffer)) {
      return;
    }
    final bytes = buffer.asUint8List();
    wipeSensitiveListBestEffort(bytes);
    _notifyBufferWiped(bytes, onBufferWiped);
  }

  void _notifyBufferWiped(
    Uint8List bytes,
    SteganographyImageBufferWipeObserver? observer,
  ) {
    try {
      observer?.call(bytes);
    } on Object {
      // Cleanup observers are diagnostic only and must not replace failures.
    }
  }

  void _notifyImageWiped(img.Image image) {
    try {
      onImageWiped?.call(image);
    } on Object {
      // Cleanup observers are diagnostic only and must not replace failures.
    }
  }
}
