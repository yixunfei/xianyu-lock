import 'dart:typed_data';

import 'sm4_primitives.dart';

abstract final class Sm4BlockTransform {
  static const int blockSize = 16;

  static int process(
    Uint8List input,
    int inputOffset,
    Uint8List output,
    int outputOffset,
    Uint32List roundKeys,
  ) {
    _checkRange(input, inputOffset, 'input');
    _checkRange(output, outputOffset, 'output');

    var x0 = Sm4Primitives.readUint32Be(input, inputOffset);
    var x1 = Sm4Primitives.readUint32Be(input, inputOffset + 4);
    var x2 = Sm4Primitives.readUint32Be(input, inputOffset + 8);
    var x3 = Sm4Primitives.readUint32Be(input, inputOffset + 12);

    for (var round = 0; round < 32; round += 4) {
      x0 =
          (x0 ^ Sm4Primitives.roundTransform(x1 ^ x2 ^ x3 ^ roundKeys[round])) &
          Sm4Primitives.wordMask;
      x1 =
          (x1 ^
              Sm4Primitives.roundTransform(
                x2 ^ x3 ^ x0 ^ roundKeys[round + 1],
              )) &
          Sm4Primitives.wordMask;
      x2 =
          (x2 ^
              Sm4Primitives.roundTransform(
                x3 ^ x0 ^ x1 ^ roundKeys[round + 2],
              )) &
          Sm4Primitives.wordMask;
      x3 =
          (x3 ^
              Sm4Primitives.roundTransform(
                x0 ^ x1 ^ x2 ^ roundKeys[round + 3],
              )) &
          Sm4Primitives.wordMask;
    }

    Sm4Primitives.writeUint32Be(output, outputOffset, x3);
    Sm4Primitives.writeUint32Be(output, outputOffset + 4, x2);
    Sm4Primitives.writeUint32Be(output, outputOffset + 8, x1);
    Sm4Primitives.writeUint32Be(output, outputOffset + 12, x0);
    return blockSize;
  }

  static void _checkRange(Uint8List bytes, int offset, String name) {
    if (offset < 0 || offset > bytes.length - blockSize) {
      throw ArgumentError.value(
        offset,
        '${name}Offset',
        'A complete 16-byte SM4 block must fit in the $name buffer.',
      );
    }
  }
}
