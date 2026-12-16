import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

/// Only the latest received message is available for display, for 30 seconds.
/// No immutable plaintext transcript is retained by the model. Rendering still
/// creates a Dart String, whose memory cannot be reliably wiped by the VM.
final class EphemeralMessageWindow {
  EphemeralMessageWindow(this.onExpired);

  final void Function() onExpired;
  Uint8List? _bytes;
  Timer? _expiry;

  List<String> get messages {
    final bytes = _bytes;
    return bytes == null ? const [] : [utf8.decode(bytes)];
  }

  void replace(Uint8List bytes) {
    // Reject malformed UTF-8 before replacing the current display.
    utf8.decode(bytes);
    clear();
    _bytes = Uint8List.fromList(bytes);
    _expiry = Timer(const Duration(seconds: 30), () {
      clear();
      onExpired();
    });
  }

  void clear() {
    _expiry?.cancel();
    _expiry = null;
    final bytes = _bytes;
    _bytes = null;
    if (bytes != null) wipeSensitiveListBestEffort(bytes);
  }
}
