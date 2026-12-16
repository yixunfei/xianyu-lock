import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

bool verifySecureInputNativeBackedViewTestSeam() {
  final allocation = calloc<Uint8>(4);
  try {
    final Uint8List view = allocation.asTypedList(4);
    view.setAll(0, const <int>[0x53, 0x49, 0x56, 0x57]);
    final matches = allocation[0] == 0x53 && allocation[3] == 0x57;
    view.fillRange(0, view.length, 0);
    return matches && view.every((value) => value == 0);
  } finally {
    calloc.free(allocation);
  }
}
