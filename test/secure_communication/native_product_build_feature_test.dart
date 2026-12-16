import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('product native asset links the complete durable session stack', () {
    final buildHook = File('hook/build.dart').readAsStringSync();

    expect(buildHook, contains("'secure-communication-durable-provider'"));
    expect(buildHook, contains("'secure-communication-openmls-provider'"));
    expect(buildHook, contains(".resolve('.r/')"));
    expect(buildHook, contains('Platform.isWindows'));
  });

  test('linked candidate features do not open static product capabilities', () {
    final nativeBoundary = File('rust/src/secure_communication/ffi.rs')
        .readAsStringSync();

    expect(
      nativeBoundary,
      contains(
        'pub const CAPABILITIES: u64 =\n'
        '    CAPABILITY_IDENTITY | CAPABILITY_INVITATION | '
        'CAPABILITY_CAPSULE_INSPECTION;',
      ),
    );
  });
}
