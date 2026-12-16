import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'secure_keyboard_audio_route_fingerprint.dart';
import 'secure_keyboard_policy.dart';

abstract interface class SecureKeyboardRuleStore {
  Future<SecureKeyboardProtectedRule?> read();

  Future<SecureKeyboardProtectedLayerScope?> readLayerScope();

  Future<void> write(SecureKeyboardProtectedRule rule);

  Future<void> writeLayerScope(SecureKeyboardProtectedLayerScope scope);

  Future<void> delete();

  Future<void> deleteLayerScope();
}

final class PlatformSecureKeyboardRuleStore implements SecureKeyboardRuleStore {
  PlatformSecureKeyboardRuleStore({FlutterSecureStorage? secureStorage})
    : _secureStorage = secureStorage ?? _defaultSecureStorage;

  static const String _storageKey = 'secure_keyboard_protected_rule_v1';
  static const String _layerScopeStorageKey = 'secure_keyboard_layer_scope_v1';
  static const int _formatVersion = 1;
  static const int _layerScopeFormatVersion = 1;
  static const int _maximumEncodedLength = 1280;
  static const int _maximumLayerScopeEncodedLength = 128;
  static const FlutterSecureStorage _defaultSecureStorage =
      FlutterSecureStorage(
        aOptions: AndroidOptions(resetOnError: false, migrateWithBackup: true),
        iOptions: IOSOptions(
          accessibility: KeychainAccessibility.unlocked_this_device,
        ),
        mOptions: MacOsOptions(
          accessibility: KeychainAccessibility.unlocked_this_device,
        ),
      );

  final FlutterSecureStorage _secureStorage;

  @override
  Future<SecureKeyboardProtectedRule?> read() async {
    final encoded = await _secureStorage.read(key: _storageKey);
    if (encoded == null) {
      return null;
    }
    if (encoded.isEmpty || encoded.length > _maximumEncodedLength) {
      throw const FormatException('Secure keyboard rule has invalid length.');
    }
    final raw = jsonDecode(encoded);
    if (raw is! Map<String, Object?> ||
        raw.length != _protectedRuleKeys.length ||
        !raw.keys.toSet().containsAll(_protectedRuleKeys) ||
        raw['version'] != _formatVersion) {
      throw const FormatException('Secure keyboard rule has invalid schema.');
    }
    final rule = _decodeProtectedRule(raw);
    if (rule == null || !_isValidProtectedRule(rule)) {
      throw const FormatException('Secure keyboard rule has invalid values.');
    }
    return rule;
  }

  @override
  Future<SecureKeyboardProtectedLayerScope?> readLayerScope() async {
    final encoded = await _secureStorage.read(key: _layerScopeStorageKey);
    if (encoded == null) {
      return null;
    }
    if (encoded.isEmpty || encoded.length > _maximumLayerScopeEncodedLength) {
      throw const FormatException(
        'Secure keyboard layer scope has invalid length.',
      );
    }
    final raw = jsonDecode(encoded);
    if (raw is! Map<String, Object?> ||
        raw.length != 3 ||
        raw.keys.toSet().difference(_protectedLayerScopeKeys).isNotEmpty ||
        raw['version'] != _layerScopeFormatVersion ||
        raw['revision'] is! int ||
        raw['scopeMask'] is! int) {
      throw const FormatException(
        'Secure keyboard layer scope has invalid schema.',
      );
    }
    final revision = raw['revision']! as int;
    final mask = raw['scopeMask']! as int;
    if (!_isValidRevision(revision) || mask < 1 || mask > 7) {
      throw const FormatException(
        'Secure keyboard layer scope has invalid values.',
      );
    }
    return SecureKeyboardProtectedLayerScope(
      revision: revision,
      scope: SecureKeyboardLayerScope.fromMask(mask),
    );
  }

  @override
  Future<void> write(SecureKeyboardProtectedRule rule) async {
    if (!_isValidProtectedRule(rule)) {
      throw ArgumentError.value(
        rule,
        'rule',
        'Secure keyboard protected profile is invalid.',
      );
    }
    final encoded = jsonEncode(<String, Object?>{
      'version': _formatVersion,
      ...rule.toJson(),
    });
    await _secureStorage.write(key: _storageKey, value: encoded);
  }

  @override
  Future<void> writeLayerScope(SecureKeyboardProtectedLayerScope scope) async {
    if (!_isValidRevision(scope.revision) ||
        scope.scope.mask < 1 ||
        scope.scope.mask > 7) {
      throw ArgumentError.value(
        scope,
        'scope',
        'Secure keyboard protected layer scope is invalid.',
      );
    }
    final encoded = jsonEncode(<String, Object?>{
      'version': _layerScopeFormatVersion,
      'revision': scope.revision,
      'scopeMask': scope.scope.mask,
    });
    await _secureStorage.write(key: _layerScopeStorageKey, value: encoded);
  }

  @override
  Future<void> delete() => _secureStorage.delete(key: _storageKey);

  @override
  Future<void> deleteLayerScope() =>
      _secureStorage.delete(key: _layerScopeStorageKey);
}

const Set<String> _protectedLayerScopeKeys = <String>{
  'version',
  'revision',
  'scopeMask',
};

const Set<String> _protectedRuleKeys = <String>{
  'version',
  'template',
  'offset',
  'revision',
  'enabled',
  'layerCount',
  'paletteId',
  'challengePolicy',
  'challengeIntervalCharacters',
  'signalMode',
  'hapticStrength',
  'signalRepeats',
  'privateAudioAcknowledged',
  'privateAudioRouteFingerprint',
  'privateAudioRouteManuallyConfirmed',
  'calibrationPassed',
  'systemAuthGate',
};

SecureKeyboardProtectedRule? _decodeProtectedRule(Map<String, Object?> raw) {
  final template = _enumByName(
    SecureKeyboardRuleTemplate.values,
    raw['template'],
  );
  final challengePolicy = _enumByName(
    SecureKeyboardChallengePolicy.values,
    raw['challengePolicy'],
  );
  final signalMode = _enumByName(
    SecureKeyboardSignalMode.values,
    raw['signalMode'],
  );
  final hapticStrength = _enumByName(
    SecureKeyboardHapticStrength.values,
    raw['hapticStrength'],
  );
  if (template == null ||
      challengePolicy == null ||
      signalMode == null ||
      hapticStrength == null ||
      raw['offset'] is! int ||
      raw['revision'] is! int ||
      raw['enabled'] is! bool ||
      raw['layerCount'] is! int ||
      raw['paletteId'] is! int ||
      raw['challengeIntervalCharacters'] is! int ||
      raw['signalRepeats'] is! int ||
      raw['privateAudioAcknowledged'] is! bool ||
      raw['privateAudioRouteFingerprint'] != null &&
          raw['privateAudioRouteFingerprint'] is! String ||
      raw['privateAudioRouteManuallyConfirmed'] is! bool ||
      raw['calibrationPassed'] is! bool ||
      raw['systemAuthGate'] is! bool) {
    return null;
  }
  return SecureKeyboardProtectedRule(
    template: template,
    offset: raw['offset']! as int,
    revision: raw['revision']! as int,
    enabled: raw['enabled']! as bool,
    layerCount: raw['layerCount']! as int,
    paletteId: raw['paletteId']! as int,
    challengePolicy: challengePolicy,
    challengeIntervalCharacters: raw['challengeIntervalCharacters']! as int,
    signalMode: signalMode,
    hapticStrength: hapticStrength,
    signalRepeats: raw['signalRepeats']! as int,
    privateAudioAcknowledged: raw['privateAudioAcknowledged']! as bool,
    privateAudioRouteFingerprint:
        raw['privateAudioRouteFingerprint'] as String?,
    privateAudioRouteManuallyConfirmed:
        raw['privateAudioRouteManuallyConfirmed']! as bool,
    calibrationPassed: raw['calibrationPassed']! as bool,
    systemAuthGate: raw['systemAuthGate']! as bool,
  );
}

bool _isValidProtectedRule(SecureKeyboardProtectedRule rule) {
  return rule.offset >= SecureKeyboardSideChannelConfig.minimumRuleOffset &&
      rule.offset <= SecureKeyboardSideChannelConfig.maximumRuleOffset &&
      rule.revision >= 1 &&
      rule.revision <= 0x1fffffffffffff &&
      rule.layerCount >= SecureKeyboardSideChannelConfig.minimumLayerCount &&
      rule.layerCount <= SecureKeyboardSideChannelConfig.maximumLayerCount &&
      rule.paletteId >= 0 &&
      rule.paletteId < secureKeyboardPalettePresets.length &&
      rule.challengeIntervalCharacters >=
          SecureKeyboardSideChannelConfig.minimumChallengeIntervalCharacters &&
      rule.challengeIntervalCharacters <=
          SecureKeyboardSideChannelConfig.maximumChallengeIntervalCharacters &&
      rule.signalRepeats >=
          SecureKeyboardSideChannelConfig.minimumSignalRepeats &&
      rule.signalRepeats <=
          SecureKeyboardSideChannelConfig.maximumSignalRepeats &&
      (rule.template != SecureKeyboardRuleTemplate.oddEven ||
          rule.layerCount == 2) &&
      (rule.privateAudioRouteFingerprint == null ||
          isValidSecureKeyboardAudioRouteFingerprint(
            rule.privateAudioRouteFingerprint,
          )) &&
      (!rule.privateAudioRouteManuallyConfirmed ||
          rule.privateAudioRouteFingerprint != null) &&
      (rule.privateAudioRouteFingerprint == null ||
          rule.privateAudioAcknowledged) &&
      (rule.signalMode != SecureKeyboardSignalMode.haptic ||
          rule.privateAudioRouteFingerprint == null) &&
      (!rule.enabled || rule.calibrationPassed) &&
      (!rule.calibrationPassed ||
          rule.signalMode != SecureKeyboardSignalMode.privateAudio ||
          rule.privateAudioAcknowledged);
}

bool _isValidRevision(int revision) =>
    revision >= 1 && revision <= 0x1fffffffffffff;

T? _enumByName<T extends Enum>(List<T> values, Object? raw) {
  if (raw is! String) {
    return null;
  }
  for (final value in values) {
    if (value.name == raw) {
      return value;
    }
  }
  return null;
}
