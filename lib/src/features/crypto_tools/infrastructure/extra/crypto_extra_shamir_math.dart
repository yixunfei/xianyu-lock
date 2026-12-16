import 'package:meta/meta.dart';

import 'crypto_extra_contracts.dart';
import 'crypto_extra_primitives.dart';

@internal
mixin CryptoExtraShamirMath on CryptoExtraPrimitives {
  int cryptoExtraEvaluateShamirPolynomial(List<int> coefficients, int x) {
    var result = 0;
    for (var index = coefficients.length - 1; index >= 0; index -= 1) {
      result = cryptoExtraGfMul(result, x) ^ coefficients[index];
    }
    return result;
  }

  int cryptoExtraGfMul(int a, int b) {
    var left = a & 0xff;
    var right = b & 0xff;
    var product = 0;
    while (right > 0) {
      if ((right & 1) != 0) {
        product ^= left;
      }
      final carry = left & 0x80;
      left = (left << 1) & 0xff;
      if (carry != 0) {
        left ^= 0x1b;
      }
      right >>= 1;
    }
    return product & 0xff;
  }

  int _gfPow(int value, int exponent) {
    var result = 1;
    var base = value & 0xff;
    var active = exponent;
    while (active > 0) {
      if ((active & 1) != 0) {
        result = cryptoExtraGfMul(result, base);
      }
      base = cryptoExtraGfMul(base, base);
      active >>= 1;
    }
    return result;
  }

  int cryptoExtraGfDiv(int numerator, int denominator) {
    if (denominator == 0) {
      throw const ToolboxCryptoExtraException('Share interpolation failed.');
    }
    if (numerator == 0) {
      return 0;
    }
    return cryptoExtraGfMul(numerator, _gfPow(denominator, 254));
  }
}
