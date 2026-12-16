import 'dart:async';
import 'dart:typed_data';

import 'package:unorm_dart/unorm_dart.dart' as unorm;

import '../../../core/crypto/strict_utf8_validation.dart';
import '../application/text_steganography_ports.dart';
import '../domain/text_steganography_models.dart';
import 'text_steganography_native.dart' as native;

typedef TextSteganographyCarrierInspection = Uint64List Function(
  List<String> carriers,
  TextSteganographyProfileId profile,
);

/// Selects public carriers using the native parser's conservative Q16
/// capacity. Remaining entries are copied through unchanged by merge.
final class DeterministicTextSteganographyCarrierAdmissionPlanner
    implements TextSteganographyCarrierAdmissionPlanner {
  const DeterministicTextSteganographyCarrierAdmissionPlanner({
    this._inspectCarriers =
        native.CryptoNativeTextSteganography.inspectCarriers,
  });

  final TextSteganographyCarrierInspection _inspectCarriers;
  static const int _inspectionChunkSize = 2048;

  @override
  Future<TextSteganographyCarrierAdmissionPlan> plan(
    List<String> carriers, {
    required TextSteganographyProfileId profile,
    required int oversizedCarrierCount,
    required TextSteganographyCancellationSignal cancellation,
  }) async {
    if (carriers.isEmpty) {
      throw ArgumentError.value(carriers.length, 'carriers.length');
    }
    final capacity = Uint64List(carriers.length);
    final compatible = <int>[];
    var compatibleCarrierCount = 0;
    for (
      var start = 0;
      start < carriers.length;
      start += _inspectionChunkSize
    ) {
      cancellation.throwIfCancelled();
      final end = (start + _inspectionChunkSize).clamp(0, carriers.length);
      final indices = <int>[];
      final candidates = <String>[];
      for (var index = start; index < end; index += 1) {
        if (_isNativeCompatible(carriers[index], profile)) {
          compatibleCarrierCount += 1;
          compatible.add(index);
          indices.add(index);
          candidates.add(carriers[index]);
        }
      }
      if (candidates.isNotEmpty) {
        final inspected = _inspectCarriers(candidates, profile);
        if (inspected.length != candidates.length) {
          throw StateError('Native carrier inspection length mismatch.');
        }
        for (var index = 0; index < indices.length; index += 1) {
          capacity[indices[index]] = inspected[index];
        }
      }
      await Future<void>.delayed(Duration.zero);
    }
    cancellation.throwIfCancelled();
    var selected = compatible;
    if (selected.length > TextSteganographyProfile.maximumCarriers) {
      const windowSize =
          TextSteganographyProfile.probabilityAdmissionWindowCarriers;
      const windowLimit =
          TextSteganographyProfile.maximumCarriers ~/ windowSize;
      final windows = <({int start, BigInt capacity})>[];
      for (var start = 0; start < selected.length; start += windowSize) {
        final end = (start + windowSize).clamp(0, selected.length);
        var total = BigInt.zero;
        for (var index = start; index < end; index += 1) {
          total += BigInt.from(capacity[selected[index]]);
        }
        final required =
            BigInt.from(
              TextSteganographyProfile.probabilityAdmissionBits +
                  TextSteganographyProfile.probabilityAdmissionSafetyBits,
            ) <<
            16;
        if (end - start == windowSize && total >= required) {
          windows.add((start: start, capacity: total));
        }
      }
      windows.sort((left, right) {
        final comparison = right.capacity.compareTo(left.capacity);
        return comparison != 0
            ? comparison
            : selected[left.start].compareTo(selected[right.start]);
      });
      selected = <int>[
        for (final window in windows.take(windowLimit))
          ...selected.sublist(window.start, window.start + windowSize),
      ]..sort();
    }
    return TextSteganographyCarrierAdmissionPlan(
      profile: profile,
      sourceCount: carriers.length,
      admittedIndices: selected,
      compatibleCarrierCount: compatibleCarrierCount,
      oversizedCarrierCount: oversizedCarrierCount,
    );
  }
}

bool _isNativeCompatible(String value, TextSteganographyProfileId profile) =>
    switch (profile) {
      TextSteganographyProfileId.technicalStatus =>
        _isTechnicalStatusCompatible(value),
      TextSteganographyProfileId.chineseLongform ||
      TextSteganographyProfileId.chineseLongformCvc1 =>
        _isChineseLongformCompatible(value),
    };

bool _isTechnicalStatusCompatible(String value) {
  if (unorm.nfc(value) != value) {
    return false;
  }
  try {
    StrictUtf8Validation.encodedLength(
      value,
      maximumBytes: TextSteganographyProfile.maximumCarrierUtf8Bytes,
    );
  } on Object {
    return false;
  }
  if (value.startsWith(' ') || value.endsWith(' ') || value.contains('  ')) {
    return false;
  }
  var scalarCount = 0;
  var hasHan = false;
  var hasAsciiLetter = false;
  for (final scalar in value.runes) {
    scalarCount += 1;
    final character = String.fromCharCode(scalar);
    if (_isHan(scalar)) {
      hasHan = true;
    }
    if ((scalar >= 0x41 && scalar <= 0x5a) ||
        (scalar >= 0x61 && scalar <= 0x7a)) {
      hasAsciiLetter = true;
    }
    if ((character.trim().isEmpty && scalar != 0x20) ||
        character == '`' ||
        _isForbiddenScalar(scalar)) {
      return false;
    }
  }
  return scalarCount >= 10 && scalarCount <= 100 && hasHan && hasAsciiLetter;
}

bool _isChineseLongformCompatible(String value) {
  if (unorm.nfc(value) != value) {
    return false;
  }
  final scalars = value.runes.toList(growable: false);
  var indent = 0;
  while (indent < scalars.length && scalars[indent] == 0x3000) {
    indent += 1;
  }
  if (indent < 1 || indent > 2 || indent == scalars.length) {
    return false;
  }
  int utf8Bytes;
  try {
    utf8Bytes = StrictUtf8Validation.encodedLength(
      value,
      maximumBytes: TextSteganographyProfile.maximumCarrierUtf8Bytes,
    );
  } on Object {
    return false;
  }
  if (indent == 1 &&
      utf8Bytes + 3 > TextSteganographyProfile.maximumCarrierUtf8Bytes) {
    return false;
  }
  var hasHan = false;
  for (var index = indent; index < scalars.length; index += 1) {
    final scalar = scalars[index];
    if (_isHan(scalar)) {
      hasHan = true;
    }
    if (scalar == 0x60 ||
        _isForbiddenScalar(scalar) ||
        _isUnicodeWhitespace(scalar) && scalar != 0x20 && scalar != 0x3000) {
      return false;
    }
  }
  return hasHan;
}

bool _isHan(int scalar) =>
    scalar >= 0x3400 && scalar <= 0x4dbf ||
    scalar >= 0x4e00 && scalar <= 0x9fff;

bool _isForbiddenScalar(int scalar) =>
    scalar < 0x20 ||
    scalar >= 0x7f && scalar <= 0x9f ||
    scalar >= 0x300 && scalar <= 0x36f ||
    scalar >= 0x1ab0 && scalar <= 0x1aff ||
    scalar >= 0x1dc0 && scalar <= 0x1dff ||
    scalar >= 0x20d0 && scalar <= 0x20ff ||
    scalar >= 0xfe20 && scalar <= 0xfe2f ||
    scalar >= 0x200b && scalar <= 0x200f ||
    scalar >= 0x202a && scalar <= 0x202e ||
    scalar >= 0x2060 && scalar <= 0x206f ||
    scalar == 0xfeff ||
    scalar >= 0xfe00 && scalar <= 0xfe0f ||
    scalar >= 0xe0100 && scalar <= 0xe01ef ||
    scalar >= 0xe000 && scalar <= 0xf8ff;

bool _isUnicodeWhitespace(int scalar) =>
    scalar >= 0x9 && scalar <= 0xd ||
    scalar == 0x20 ||
    scalar == 0x85 ||
    scalar == 0xa0 ||
    scalar == 0x1680 ||
    scalar >= 0x2000 && scalar <= 0x200a ||
    scalar == 0x2028 ||
    scalar == 0x2029 ||
    scalar == 0x202f ||
    scalar == 0x205f ||
    scalar == 0x3000;
