import 'dart:typed_data';

int _wipeObservationSink = 0;

/// Best-effort in-place clearing for application-owned Dart heap bytes.
///
/// Native secrets use Rust `zeroize` or the FFI secure-zero primitive instead.
/// Dart has no language-level volatile-write or compiler-fence API for heap
/// typed data, so this cannot honestly promise strict zeroization. Keeping the
/// full write and sampled readback in non-inlined functions makes the operation
/// observable without a second full scan. Sampling is not a zeroization proof.
@pragma('vm:never-inline')
@pragma('dart2js:noInline')
void wipeSensitiveBytes(Uint8List? bytes) {
  if (bytes == null) {
    return;
  }
  bytes.fillRange(0, bytes.length, 0);
  _observeSensitiveWipe(bytes);
}

@pragma('vm:never-inline')
@pragma('dart2js:noInline')
void _observeSensitiveWipe(Uint8List bytes) {
  var residual = 0;
  final stride = (bytes.length ~/ 64).clamp(1, bytes.length + 1);
  for (var index = 0; index < bytes.length; index += stride) {
    residual |= bytes[index];
  }
  if (bytes.isNotEmpty) residual |= bytes.last;
  _wipeObservationSink =
      (_wipeObservationSink ^ residual ^ bytes.length) & 0x3fffffff;
}

/// Clears a mutable byte list without masking an earlier operation failure.
///
/// Provider and plugin implementations may expose read-only list views. Those
/// buffers are not owned by the application and can only be released by
/// dropping the reference.
void wipeSensitiveListBestEffort(List<int>? bytes) {
  if (bytes == null) {
    return;
  }
  try {
    bytes.fillRange(0, bytes.length, 0);
    if (bytes is Uint8List) {
      _observeSensitiveWipe(bytes);
    }
  } on Object {
    // Never replace the primary failure with provider cleanup behavior.
  }
}
