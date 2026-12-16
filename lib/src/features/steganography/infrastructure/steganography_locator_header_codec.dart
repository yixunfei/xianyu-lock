import 'dart:convert';
import 'dart:typed_data';

import '../domain/steganography_models.dart';
import 'steganography_binary_codec.dart';
import 'steganography_wire_format.dart';

/// Encodes and inspects the fixed-size public locator descriptor shared by
/// image, WAV and ISO BMFF carriers.
final class SteganographyLocatorHeaderCodec {
  const SteganographyLocatorHeaderCodec();

  static const int saltLength = 16;
  static const int imageHeaderLength = 23;
  static const int mediaHeaderLength = 23;
  static const int imageDeniableAncillaryLength = 6;
  static const int mediaDeniableAncillaryLength = 6;
  static const int _settingsCount = 18;
  static final List<int> _guardedMagic = ascii.encode(
    SteganographyWireFormat.locatorGuardedMagic,
  );
  static final List<int> _legacyImageGuardedMagic = ascii.encode('VSSGO2');
  static final List<int> _legacyMediaGuardedMagic = ascii.encode('CVSMG1');
  static const int _guardedAncillaryLength = 6;

  Uint8List encodeImage({
    required Uint8List locatorSalt,
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required ToolboxSteganographyLocatorStrength strength,
    required ToolboxSteganographyCarrierProtectionMode protectionMode,
    required int hintSearchStart,
    Uint8List? deniableAncillary,
  }) {
    return _encode(
      locatorSalt: locatorSalt,
      algorithm: algorithm,
      strength: strength,
      protectionMode: protectionMode,
      mediaKind: ToolboxSteganographyMediaKind.image,
      hintSearchStart: hintSearchStart,
      deniableAncillary: deniableAncillary,
    );
  }

  Uint8List encodeMedia({
    required Uint8List locatorSalt,
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required ToolboxSteganographyLocatorStrength strength,
    required ToolboxSteganographyCarrierProtectionMode protectionMode,
    required ToolboxSteganographyMediaKind mediaKind,
    required int hintSearchStart,
    Uint8List? deniableAncillary,
  }) {
    if (mediaKind == ToolboxSteganographyMediaKind.image) {
      throw const ToolboxSteganographyException(
        'Locator header media kind is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return _encode(
      locatorSalt: locatorSalt,
      algorithm: algorithm,
      strength: strength,
      protectionMode: protectionMode,
      mediaKind: mediaKind,
      hintSearchStart: hintSearchStart,
      deniableAncillary: deniableAncillary,
    );
  }

  SteganographyLocatorHeaderInspection? inspectImage(Uint8List header) {
    return _inspect(
      header,
      expectedMediaKind: ToolboxSteganographyMediaKind.image,
    );
  }

  SteganographyLocatorHeaderInspection? inspectMedia(
    Uint8List header, {
    required ToolboxSteganographyMediaKind mediaKind,
  }) {
    if (mediaKind == ToolboxSteganographyMediaKind.image) {
      return null;
    }
    return _inspect(header, expectedMediaKind: mediaKind);
  }

  bool isValidDeniableImageSalt(Uint8List salt) {
    return _isValidDeniableSalt(salt);
  }

  bool isValidDeniableMediaSalt(Uint8List salt) {
    return _isValidDeniableSalt(salt);
  }

  Uint8List _encode({
    required Uint8List locatorSalt,
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required ToolboxSteganographyLocatorStrength strength,
    required ToolboxSteganographyCarrierProtectionMode protectionMode,
    required ToolboxSteganographyMediaKind mediaKind,
    required int hintSearchStart,
    required Uint8List? deniableAncillary,
  }) {
    _validateSalt(locatorSalt);
    final ancillary =
        protectionMode == ToolboxSteganographyCarrierProtectionMode.guarded
        ? _guardedAncillary(mediaKind)
        : _requireAncillary(deniableAncillary, _guardedAncillaryLength);
    final hint = _settingsHint(
      locatorSalt: locatorSalt,
      ancillary: ancillary,
      algorithm: algorithm,
      strength: strength,
      searchStart: hintSearchStart,
    );
    return protectionMode == ToolboxSteganographyCarrierProtectionMode.guarded
        ? Uint8List.fromList(<int>[...ancillary, ...locatorSalt, hint])
        : Uint8List.fromList(<int>[...locatorSalt, hint, ...ancillary]);
  }

  SteganographyLocatorHeaderInspection? _inspect(
    Uint8List header, {
    required ToolboxSteganographyMediaKind expectedMediaKind,
  }) {
    if (header.length != imageHeaderLength) {
      return null;
    }
    if (startsWithBytes(header, _legacyImageGuardedMagic) ||
        startsWithBytes(header, _legacyMediaGuardedMagic)) {
      return null;
    }
    final guarded = startsWithBytes(header, _guardedMagic);
    if (guarded &&
        (header[4] != SteganographyWireFormat.locatorVersion ||
            header[5] != expectedMediaKind.formatCode)) {
      return null;
    }
    final fields = _readFields(header, guarded: guarded);
    return _inspectFields(
      fields,
      mediaKind: expectedMediaKind,
      confidence: guarded
          ? ToolboxSteganographyHeaderConfidence.guarded
          : ToolboxSteganographyHeaderConfidence.ambiguous,
    );
  }

  Uint8List _guardedAncillary(ToolboxSteganographyMediaKind mediaKind) {
    return Uint8List.fromList(<int>[
      ..._guardedMagic,
      SteganographyWireFormat.locatorVersion,
      mediaKind.formatCode,
    ]);
  }

  _LocatorHeaderFields _readFields(Uint8List header, {required bool guarded}) {
    if (guarded) {
      const saltStart = _guardedAncillaryLength;
      return _LocatorHeaderFields(
        salt: Uint8List.fromList(
          header.sublist(saltStart, saltStart + saltLength),
        ),
        hint: header.last,
        ancillary: Uint8List.fromList(header.sublist(0, saltStart)),
      );
    }
    return _LocatorHeaderFields(
      salt: Uint8List.fromList(header.sublist(0, saltLength)),
      hint: header[saltLength],
      ancillary: Uint8List.fromList(header.sublist(saltLength + 1)),
    );
  }

  SteganographyLocatorHeaderInspection? _inspectFields(
    _LocatorHeaderFields fields, {
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyHeaderConfidence confidence,
  }) {
    if (!_isNonZeroSalt(fields.salt)) {
      return null;
    }
    final settings = _settingsFromHeader(
      locatorSalt: fields.salt,
      hint: fields.hint,
      ancillary: fields.ancillary,
    );
    if (settings == null) {
      return null;
    }
    return SteganographyLocatorHeaderInspection(
      salt: fields.salt,
      mediaKind: mediaKind,
      algorithm: settings.algorithm,
      strength: settings.strength,
      confidence: confidence,
    );
  }

  int _settingsHint({
    required Uint8List locatorSalt,
    required Uint8List ancillary,
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required ToolboxSteganographyLocatorStrength strength,
    required int searchStart,
  }) {
    final target = _settingsIndex(algorithm, strength);
    for (var offset = 0; offset < 256; offset += 1) {
      final candidate = (searchStart + offset) & 0xff;
      if (_settingsSelector(locatorSalt, candidate, ancillary) == target) {
        return candidate;
      }
    }
    throw StateError('Locator settings hint is unreachable.');
  }

  int _settingsIndex(
    ToolboxSteganographyLocatorAlgorithm algorithm,
    ToolboxSteganographyLocatorStrength strength,
  ) {
    final strengthBase = switch (strength) {
      ToolboxSteganographyLocatorStrength.standard => 0,
      ToolboxSteganographyLocatorStrength.strong => 6,
      ToolboxSteganographyLocatorStrength.extreme => 12,
    };
    final algorithmOffset = switch (algorithm) {
      ToolboxSteganographyLocatorAlgorithm.sha256 => 0,
      ToolboxSteganographyLocatorAlgorithm.sha512 => 1,
      ToolboxSteganographyLocatorAlgorithm.sm3 => 2,
      ToolboxSteganographyLocatorAlgorithm.sha256Sm3 => 3,
      ToolboxSteganographyLocatorAlgorithm.sha512Sm3 => 4,
      ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3 => 5,
    };
    return strengthBase + algorithmOffset;
  }

  int _settingsSelector(Uint8List locatorSalt, int hint, Uint8List ancillary) {
    if (locatorSalt.length != saltLength ||
        ancillary.length != imageDeniableAncillaryLength ||
        hint < 0 ||
        hint > 255) {
      throw const ToolboxSteganographyException(
        'Locator header is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    var sum = hint;
    for (final byte in locatorSalt) {
      sum += byte;
    }
    for (final byte in ancillary) {
      sum += byte;
    }
    return ((sum % _settingsCount) + 2) % _settingsCount;
  }

  _LocatorSettings? _settingsFromHeader({
    required Uint8List locatorSalt,
    required int hint,
    required Uint8List ancillary,
  }) {
    if (locatorSalt.length != saltLength ||
        ancillary.length != imageDeniableAncillaryLength ||
        hint < 0 ||
        hint > 255) {
      return null;
    }
    final value = _settingsSelector(locatorSalt, hint, ancillary);
    final strength = switch (value ~/ 6) {
      0 => ToolboxSteganographyLocatorStrength.standard,
      1 => ToolboxSteganographyLocatorStrength.strong,
      2 => ToolboxSteganographyLocatorStrength.extreme,
      _ => null,
    };
    final algorithm = switch (value % 6) {
      0 => ToolboxSteganographyLocatorAlgorithm.sha256,
      1 => ToolboxSteganographyLocatorAlgorithm.sha512,
      2 => ToolboxSteganographyLocatorAlgorithm.sm3,
      3 => ToolboxSteganographyLocatorAlgorithm.sha256Sm3,
      4 => ToolboxSteganographyLocatorAlgorithm.sha512Sm3,
      5 => ToolboxSteganographyLocatorAlgorithm.sha256Sha512Sm3,
      _ => null,
    };
    return strength == null || algorithm == null
        ? null
        : _LocatorSettings(algorithm: algorithm, strength: strength);
  }

  Uint8List _requireAncillary(Uint8List? value, int expectedLength) {
    if (value == null || value.length != expectedLength) {
      throw const ToolboxSteganographyException(
        'Locator header is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return value;
  }

  void _validateSalt(Uint8List locatorSalt) {
    if (!_isNonZeroSalt(locatorSalt)) {
      throw const ToolboxSteganographyException(
        'Crypto KDF parameters are invalid.',
      );
    }
  }

  bool _isNonZeroSalt(Uint8List salt) {
    return salt.length == saltLength && salt.any((byte) => byte != 0);
  }

  bool _isValidDeniableSalt(Uint8List salt) {
    return _isNonZeroSalt(salt) &&
        !startsWithBytes(salt, _guardedMagic) &&
        !startsWithBytes(salt, _legacyImageGuardedMagic) &&
        !startsWithBytes(salt, _legacyMediaGuardedMagic);
  }
}

final class SteganographyLocatorHeaderInspection {
  const SteganographyLocatorHeaderInspection({
    required this.salt,
    required this.mediaKind,
    required this.algorithm,
    required this.strength,
    required this.confidence,
  });

  final Uint8List salt;
  final ToolboxSteganographyMediaKind mediaKind;
  final ToolboxSteganographyLocatorAlgorithm algorithm;
  final ToolboxSteganographyLocatorStrength strength;
  final ToolboxSteganographyHeaderConfidence confidence;
}

final class _LocatorHeaderFields {
  const _LocatorHeaderFields({
    required this.salt,
    required this.hint,
    required this.ancillary,
  });

  final Uint8List salt;
  final int hint;
  final Uint8List ancillary;
}

final class _LocatorSettings {
  const _LocatorSettings({required this.algorithm, required this.strength});

  final ToolboxSteganographyLocatorAlgorithm algorithm;
  final ToolboxSteganographyLocatorStrength strength;
}
