import 'dart:io';

// Shared by Dart clients and the Python service fixtures in this checkout.
final String loopbackTlsRoot = _prepare();

String _prepare() {
  const root = '.dart_tool/loopback-tls';
  if (!Directory(root).existsSync()) {
    final result = Process.runSync(Platform.isWindows ? 'python' : 'python3', [
      'test/secure_communication/fixtures/prepare_tls.py',
    ]);
    if (result.exitCode != 0) {
      throw StateError('Could not prepare the local TLS test fixtures.');
    }
  }
  return root;
}
