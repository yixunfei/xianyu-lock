import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';

import 'sm4_constants.dart';
import 'sm4_primitives.dart';

abstract final class Sm4KeySchedule {
  static Uint32List expand(Uint8List key, {required bool forEncryption}) {
    final state = Uint32List(36);
    final roundKeys = Uint32List(32);
    try {
      for (var index = 0; index < 4; index += 1) {
        state[index] =
            Sm4Primitives.readUint32Be(key, index * 4) ^
            Sm4Constants.familyKey[index];
      }
      for (var round = 0; round < 32; round += 1) {
        final next =
            (state[round] ^
                Sm4Primitives.keyTransform(
                  state[round + 1] ^
                      state[round + 2] ^
                      state[round + 3] ^
                      Sm4Constants.constantKey[round],
                )) &
            Sm4Primitives.wordMask;
        state[round + 4] = next;
        roundKeys[round] = next;
      }
      if (!forEncryption) {
        for (var left = 0; left < 16; left += 1) {
          final right = 31 - left;
          final temporary = roundKeys[left];
          roundKeys[left] = roundKeys[right];
          roundKeys[right] = temporary;
        }
      }
      return roundKeys;
    } finally {
      wipeSensitiveListBestEffort(state);
    }
  }
}
