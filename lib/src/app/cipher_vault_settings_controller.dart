import 'dart:async';

import 'package:flutter/foundation.dart' show listEquals;
import 'package:flutter/material.dart';

import '../services/cipher_vault_settings_repository.dart';
import '../services/cipher_vault_settings_store.dart';
import '../services/authentication_attempt_state_repository.dart';
import '../services/secure_input/secure_input_models.dart';
import '../services/secure_input/secure_keyboard_policy.dart';
import '../services/secure_input/secure_keyboard_rule_store.dart';
import '../services/secure_input/secure_keyboard_settings_coordinator.dart';
import '../services/toolbox_crypto_service.dart';
import '../services/toolbox_password_vault_models.dart';
import '../services/toolbox_steganography_service.dart';

enum CipherVaultLanguage {
  system(null),
  zh('zh'),
  en('en'),
  ja('ja'),
  de('de'),
  fr('fr'),
  es('es'),
  ru('ru');

  const CipherVaultLanguage(this.code);

  final String? code;

  Locale? get locale => code == null ? null : Locale(code!);
}

enum CipherVaultThemePreference {
  system(ThemeMode.system),
  light(ThemeMode.light),
  dark(ThemeMode.dark);

  const CipherVaultThemePreference(this.themeMode);

  final ThemeMode themeMode;
}

enum CipherVaultDensity {
  comfortable,
  compact;

  VisualDensity get visualDensity {
    return switch (this) {
      CipherVaultDensity.comfortable => VisualDensity.standard,
      CipherVaultDensity.compact => VisualDensity.compact,
    };
  }
}

enum CipherVaultAccentTheme {
  aegis(Color(0xFF286F7D)),
  graphite(Color(0xFF5F6670)),
  forest(Color(0xFF3F6B48)),
  ember(Color(0xFF9B5A34)),
  violet(Color(0xFF6D5E9C)),
  rose(Color(0xFF8A4A62));

  const CipherVaultAccentTheme(this.seedColor);

  final Color seedColor;
}

typedef _LoadedPreferences = ({
  CipherVaultLanguage language,
  CipherVaultThemePreference theme,
  CipherVaultAccentTheme accentTheme,
  CipherVaultDensity density,
  ToolboxCryptoStrength defaultCryptoStrength,
  ToolboxCryptoKeyBits defaultCryptoKeyBits,
  ToolboxSteganographyLocatorStrength defaultSteganographyLocatorStrength,
  ToolboxPasswordVaultStrength defaultPasswordVaultStrength,
  List<String>? quickModuleIds,
  Set<String>? collapsedHubSectionIds,
  bool usePlatformSecureAttemptStorage,
  bool suppressComplexCascadeNotice,
  bool confirmNewEncryptionCredentials,
  bool allowContentPaste,
  bool retainNonSensitiveStateOnBlur,
});

_LoadedPreferences _decodeLoadedPreferences(Map<String, Object?> data) => (
  language: _enumByName(
    CipherVaultLanguage.values,
    data['language'],
    CipherVaultLanguage.system,
  ),
  theme: _enumByName(
    CipherVaultThemePreference.values,
    data['theme'],
    CipherVaultThemePreference.system,
  ),
  accentTheme: _enumByName(
    CipherVaultAccentTheme.values,
    data['accentTheme'],
    CipherVaultAccentTheme.aegis,
  ),
  density: _enumByName(
    CipherVaultDensity.values,
    data['density'],
    CipherVaultDensity.comfortable,
  ),
  defaultCryptoStrength: _enumByName(
    ToolboxCryptoStrength.values,
    data['defaultCryptoStrength'],
    ToolboxCryptoStrength.standard,
  ),
  defaultCryptoKeyBits: _supportedCryptoKeyBits(
    _enumByName(
      ToolboxCryptoKeyBits.values,
      data['defaultCryptoKeyBits'],
      ToolboxCryptoKeyBits.bits256,
    ),
  ),
  defaultSteganographyLocatorStrength: _enumByName(
    ToolboxSteganographyLocatorStrength.values,
    data['defaultSteganographyLocatorStrength'],
    ToolboxSteganographyLocatorStrength.standard,
  ),
  defaultPasswordVaultStrength: _enumByName(
    ToolboxPasswordVaultStrength.values,
    data['defaultPasswordVaultStrength'],
    ToolboxPasswordVaultStrength.enhanced,
  ),
  quickModuleIds: data.containsKey('quickModuleIds')
      ? _dedupeStringList(data['quickModuleIds'])
      : null,
  collapsedHubSectionIds: data.containsKey('collapsedHubSectionIds')
      ? _dedupeStringList(data['collapsedHubSectionIds']).toSet()
      : null,
  usePlatformSecureAttemptStorage:
      data['usePlatformSecureAttemptStorage'] == true,
  suppressComplexCascadeNotice: data['suppressComplexCascadeNotice'] == true,
  confirmNewEncryptionCredentials:
      data['confirmNewEncryptionCredentials'] == true,
  allowContentPaste:
      !data.containsKey('allowContentPaste') ||
      data['allowContentPaste'] == true,
  retainNonSensitiveStateOnBlur: data['retainNonSensitiveStateOnBlur'] == true,
);

class CipherVaultSettingsController extends ChangeNotifier {
  static const List<String> defaultQuickModuleIds = <String>[
    'password_vault',
    'file_crypto',
    'steganography',
  ];

  CipherVaultSettingsController({
    CipherVaultSettingsRepository? settingsStore,
    AuthenticationAttemptStateRepository? attemptStateRepository,
    SecureKeyboardRuleStore? secureKeyboardRuleStore,
  }) : _settingsStore = settingsStore ?? CipherVaultSettingsStore(),
       _attemptStateRepository =
           attemptStateRepository ??
           AuthenticationAttemptStateRepository.shared,
       _secureKeyboardSettings = SecureKeyboardSettingsCoordinator(
         secureKeyboardRuleStore ?? PlatformSecureKeyboardRuleStore(),
       );

  final CipherVaultSettingsRepository _settingsStore;
  final AuthenticationAttemptStateRepository _attemptStateRepository;
  final SecureKeyboardSettingsCoordinator _secureKeyboardSettings;
  Future<void> _settingsOperationTail = Future<void>.value();

  CipherVaultLanguage _language = CipherVaultLanguage.system;
  CipherVaultThemePreference _theme = CipherVaultThemePreference.system;
  CipherVaultAccentTheme _accentTheme = CipherVaultAccentTheme.aegis;
  CipherVaultDensity _density = CipherVaultDensity.comfortable;
  ToolboxCryptoStrength _defaultCryptoStrength = ToolboxCryptoStrength.standard;
  ToolboxCryptoKeyBits _defaultCryptoKeyBits = ToolboxCryptoKeyBits.bits256;
  ToolboxSteganographyLocatorStrength _defaultSteganographyLocatorStrength =
      ToolboxSteganographyLocatorStrength.standard;
  ToolboxPasswordVaultStrength _defaultPasswordVaultStrength =
      ToolboxPasswordVaultStrength.enhanced;
  List<String> _quickModuleIds = List<String>.of(defaultQuickModuleIds);
  Set<String> _collapsedHubSectionIds = <String>{};
  bool _usePlatformSecureAttemptStorage = false;
  bool _suppressComplexCascadeNotice = false;
  bool _confirmNewEncryptionCredentials = false;
  bool _allowContentPaste = true;
  bool _retainNonSensitiveStateOnBlur = false;
  SecureKeyboardPolicy _secureKeyboardPolicy = const SecureKeyboardPolicy();
  SecureInputMode _secureInputMode = SecureInputMode.flutterSecure;
  SecureInputMode? _pendingSecureInputMode;
  bool _loaded = false;

  CipherVaultLanguage get language => _language;
  CipherVaultThemePreference get theme => _theme;
  CipherVaultAccentTheme get accentTheme => _accentTheme;
  CipherVaultDensity get density => _density;
  ToolboxCryptoStrength get defaultCryptoStrength => _defaultCryptoStrength;
  ToolboxCryptoKeyBits get defaultCryptoKeyBits => _defaultCryptoKeyBits;
  ToolboxSteganographyLocatorStrength get defaultSteganographyLocatorStrength =>
      _defaultSteganographyLocatorStrength;
  ToolboxPasswordVaultStrength get defaultPasswordVaultStrength =>
      _defaultPasswordVaultStrength;
  List<String> get quickModuleIds => List<String>.unmodifiable(_quickModuleIds);
  Set<String> get collapsedHubSectionIds =>
      Set<String>.unmodifiable(_collapsedHubSectionIds);
  bool get usePlatformSecureAttemptStorage => _usePlatformSecureAttemptStorage;
  bool get suppressComplexCascadeNotice => _suppressComplexCascadeNotice;
  bool get confirmNewEncryptionCredentials => _confirmNewEncryptionCredentials;
  bool get allowContentPaste => _allowContentPaste;
  bool get retainNonSensitiveStateOnBlur => _retainNonSensitiveStateOnBlur;
  SecureKeyboardPolicy get secureKeyboardPolicy => _secureKeyboardPolicy;
  SecureInputMode get secureInputMode => _secureInputMode;
  SecureInputMode? get pendingSecureInputMode => _pendingSecureInputMode;
  bool get secureInputRestartRequired => _pendingSecureInputMode != null;
  bool get loaded => _loaded;

  Locale? get locale => _language.locale;
  ThemeMode get themeMode => _theme.themeMode;
  VisualDensity get visualDensity => _density.visualDensity;

  Future<void> load() => _queueSettingsOperation(_loadNow);

  Future<void> _loadNow() async {
    final protectedLoad = await _secureKeyboardSettings.readProtection();
    final protectedRule = protectedLoad.rule;
    final protectedLayerScope = protectedLoad.layerScope;
    final protectedFallbackPolicy = SecureKeyboardPolicy(
      sideChannel: SecureKeyboardSideChannelConfig(
        systemAuthGate:
            protectedLoad.readFailed || protectedRule?.systemAuthGate == true,
      ),
    );
    _secureKeyboardPolicy = protectedFallbackPolicy;
    try {
      final data = await _settingsStore.read();
      if (data != null) {
        _applyLoadedPreferences(data);
        await _applyLoadedSecuritySettings(
          data,
          protectedRule: protectedRule,
          protectedLayerScope: protectedLayerScope,
          forceSystemAuthGate: protectedLoad.readFailed,
        );
      }
    } on Object {
      _restoreDefaults();
      _secureKeyboardPolicy = protectedFallbackPolicy;
    } finally {
      if (_usePlatformSecureAttemptStorage) {
        try {
          await _attemptStateRepository.configurePlatformSecureStorage(true);
        } on Object {
          // The app-private state remains authoritative and intact when the
          // optional platform mirror is unavailable.
          _usePlatformSecureAttemptStorage = false;
          await _saveBestEffort();
        }
      }
      _loaded = true;
      notifyListeners();
    }
  }

  void _applyLoadedPreferences(Map<String, Object?> data) {
    final loaded = _decodeLoadedPreferences(data);
    _language = loaded.language;
    _theme = loaded.theme;
    _accentTheme = loaded.accentTheme;
    _density = loaded.density;
    _defaultCryptoStrength = loaded.defaultCryptoStrength;
    _defaultCryptoKeyBits = loaded.defaultCryptoKeyBits;
    _defaultSteganographyLocatorStrength =
        loaded.defaultSteganographyLocatorStrength;
    _defaultPasswordVaultStrength = loaded.defaultPasswordVaultStrength;
    _quickModuleIds = loaded.quickModuleIds ?? _quickModuleIds;
    _collapsedHubSectionIds =
        loaded.collapsedHubSectionIds ?? _collapsedHubSectionIds;
    _usePlatformSecureAttemptStorage = loaded.usePlatformSecureAttemptStorage;
    _suppressComplexCascadeNotice = loaded.suppressComplexCascadeNotice;
    _confirmNewEncryptionCredentials = loaded.confirmNewEncryptionCredentials;
    _allowContentPaste = loaded.allowContentPaste;
    _retainNonSensitiveStateOnBlur = loaded.retainNonSensitiveStateOnBlur;
  }

  Future<void> setLanguage(CipherVaultLanguage language) =>
      _queueSettingsOperation(() async {
        if (_language == language) {
          return;
        }
        _language = language;
        notifyListeners();
        await _saveBestEffort();
      });

  Future<void> setTheme(CipherVaultThemePreference theme) =>
      _queueSettingsOperation(() async {
        if (_theme == theme) {
          return;
        }
        _theme = theme;
        notifyListeners();
        await _saveBestEffort();
      });

  Future<void> setAccentTheme(CipherVaultAccentTheme accentTheme) =>
      _queueSettingsOperation(() async {
        if (_accentTheme == accentTheme) {
          return;
        }
        _accentTheme = accentTheme;
        notifyListeners();
        await _saveBestEffort();
      });

  Future<void> setDensity(CipherVaultDensity density) =>
      _queueSettingsOperation(() async {
        if (_density == density) {
          return;
        }
        _density = density;
        notifyListeners();
        await _saveBestEffort();
      });

  Future<void> setDefaultCryptoStrength(ToolboxCryptoStrength strength) =>
      _queueSettingsOperation(() async {
        if (_defaultCryptoStrength == strength) {
          return;
        }
        _defaultCryptoStrength = strength;
        notifyListeners();
        await _saveBestEffort();
      });

  Future<void> setDefaultCryptoKeyBits(ToolboxCryptoKeyBits keyBits) =>
      _queueSettingsOperation(() async {
        final supported = _supportedCryptoKeyBits(keyBits);
        if (_defaultCryptoKeyBits == supported) {
          return;
        }
        _defaultCryptoKeyBits = supported;
        notifyListeners();
        await _saveBestEffort();
      });

  Future<void> setDefaultSteganographyLocatorStrength(
    ToolboxSteganographyLocatorStrength strength,
  ) => _queueSettingsOperation(() async {
    if (_defaultSteganographyLocatorStrength == strength) {
      return;
    }
    _defaultSteganographyLocatorStrength = strength;
    notifyListeners();
    await _saveBestEffort();
  });

  Future<void> setDefaultPasswordVaultStrength(
    ToolboxPasswordVaultStrength strength,
  ) => _queueSettingsOperation(() async {
    if (_defaultPasswordVaultStrength == strength) {
      return;
    }
    _defaultPasswordVaultStrength = strength;
    notifyListeners();
    await _saveBestEffort();
  });

  Future<void> setUsePlatformSecureAttemptStorage(
    bool enabled,
  ) => _queueSettingsOperation(() async {
    if (_usePlatformSecureAttemptStorage == enabled) {
      return;
    }
    // Migration and strict-state merge complete before the visible setting is
    // changed, so toggling cannot clear an active lockout.
    await _attemptStateRepository.configurePlatformSecureStorage(enabled);
    _usePlatformSecureAttemptStorage = enabled;
    notifyListeners();
    await _saveBestEffort();
  });

  Future<void> setSuppressComplexCascadeNotice(bool suppress) =>
      _queueSettingsOperation(() async {
        if (_suppressComplexCascadeNotice == suppress) {
          return;
        }
        _suppressComplexCascadeNotice = suppress;
        notifyListeners();
        await _saveBestEffort();
      });

  Future<bool> setConfirmNewEncryptionCredentials(bool enabled) =>
      _queueSettingsOperation(() async {
        if (_confirmNewEncryptionCredentials == enabled) return true;
        if (!await _saveBestEffort(confirmNew: enabled)) return false;
        _confirmNewEncryptionCredentials = enabled;
        notifyListeners();
        return true;
      });

  Future<bool> setRetainNonSensitiveStateOnBlur(bool enabled) =>
      _queueSettingsOperation(() async {
        if (_retainNonSensitiveStateOnBlur == enabled) return true;
        if (!await _saveBestEffort(retainOnBlur: enabled)) return false;
        _retainNonSensitiveStateOnBlur = enabled;
        notifyListeners();
        return true;
      });

  Future<bool> setAllowContentPaste(bool enabled) =>
      _queueSettingsOperation(() async {
        if (_allowContentPaste == enabled) return true;
        if (!await _saveBestEffort(contentPaste: enabled)) return false;
        _allowContentPaste = enabled;
        notifyListeners();
        return true;
      });

  Future<bool> setSecureKeyboardRandomization(
    SecureKeyboardPageFamily family,
    SecureKeyboardRandomizationMode mode,
  ) => _queueSettingsOperation(() async {
    final next = _secureKeyboardPolicy.withMode(family, mode).sanitize();
    if (next == _secureKeyboardPolicy) {
      return true;
    }
    if (!await _saveBestEffort(secureKeyboardPolicy: next)) {
      return false;
    }
    _secureKeyboardPolicy = next;
    notifyListeners();
    return true;
  });

  Future<bool> setSecureKeyboardSystemAuthGate(
    bool enabled, {
    Future<bool> Function()? verify,
  }) => setSecureKeyboardSideChannelConfig(
    _secureKeyboardPolicy.sideChannel.copyWith(systemAuthGate: enabled),
    verify: verify,
  );

  Future<bool> setSecureKeyboardSideChannelConfig(
    SecureKeyboardSideChannelConfig config, {
    Future<bool> Function()? verify,
  }) => _queueSettingsOperation(() async {
    // Check inside the serialized operation, including indirect edits made
    // with an earlier copy of the keyboard configuration.
    final current = _secureKeyboardPolicy.sideChannel.systemAuthGate;
    if (current != config.systemAuthGate &&
        (current || verify != null) &&
        !await _verifyGateChange(verify)) {
      return false;
    }
    final update = await _secureKeyboardSettings.updateSideChannel(
      currentPolicy: _secureKeyboardPolicy,
      requested: config,
      writePublicPolicy: (policy) =>
          _saveBestEffort(secureKeyboardPolicy: policy),
    );
    if (!update.saved) {
      return false;
    }
    if (update.policy != _secureKeyboardPolicy) {
      _secureKeyboardPolicy = update.policy;
      notifyListeners();
    }
    return true;
  });

  Future<T> _queueSettingsOperation<T>(Future<T> Function() operation) {
    final queued = _settingsOperationTail.then((_) => operation());
    _settingsOperationTail = queued.then<void>(
      (_) {},
      onError: (Object _, StackTrace _) {},
    );
    return queued;
  }

  /// Persists the next process-wide secure-input strategy.  The current
  /// process deliberately keeps the old mode blocked until it exits.
  Future<bool> stageSecureInputMode(
    SecureInputMode mode, {
    Future<bool> Function()? verify,
  }) => _queueSettingsOperation(() async {
    if (mode == _secureInputMode && _pendingSecureInputMode == null) {
      return true;
    }
    if (_pendingSecureInputMode == mode) return true;
    if (mode == SecureInputMode.platformNative &&
        _secureKeyboardPolicy.sideChannel.systemAuthGate &&
        !await _verifyGateChange(verify)) {
      return false;
    }
    if (!await _saveBestEffort(nextMode: mode)) return false;
    _pendingSecureInputMode = mode;
    notifyListeners();
    return true;
  });

  Future<bool> _changeShortcuts(void Function(List<String>) update) =>
      _queueSettingsOperation(() async {
        final ids = List<String>.of(_quickModuleIds);
        update(ids);
        if (listEquals(ids, _quickModuleIds)) return true;
        try {
          await _settingsStore.write(
            _settingsPayload(this, null)..['quickModuleIds'] = ids,
          );
        } on Object {
          return false;
        }
        _quickModuleIds = ids;
        notifyListeners();
        return true;
      });

  Future<bool> addQuickModule(String moduleId) => _changeShortcuts((ids) {
    final id = moduleId.trim();
    if (id.isNotEmpty && !ids.contains(id)) ids.add(id);
  });

  Future<bool> removeQuickModule(String moduleId) =>
      _changeShortcuts((ids) => ids.remove(moduleId));

  Future<bool> moveQuickModule(String moduleId, int delta) =>
      _changeShortcuts((ids) {
        final index = ids.indexOf(moduleId);
        final destination = index + delta;
        if (index >= 0 && destination >= 0 && destination < ids.length) {
          ids.insert(destination, ids.removeAt(index));
        }
      });

  Future<void> setHubSectionCollapsed(String sectionId, bool collapsed) =>
      _queueSettingsOperation(() async {
        final id = sectionId.trim();
        if (id.isEmpty) {
          return;
        }
        final nextIds = Set<String>.of(_collapsedHubSectionIds);
        if (collapsed) {
          nextIds.add(id);
        } else {
          nextIds.remove(id);
        }
        if (_setEquals(nextIds, _collapsedHubSectionIds)) {
          return;
        }
        _collapsedHubSectionIds = nextIds;
        notifyListeners();
        await _saveBestEffort();
      });

  Future<bool> resetAppearance() => _queueSettingsOperation(() async {
    final defaults = <String, Object?>{
      'theme': CipherVaultThemePreference.system.name,
      'accentTheme': CipherVaultAccentTheme.aegis.name,
      'density': CipherVaultDensity.comfortable.name,
      'quickModuleIds': List<String>.of(defaultQuickModuleIds),
      'collapsedHubSectionIds': <String>[],
    };
    try {
      await _settingsStore.write(
        _settingsPayload(this, null)..addAll(defaults),
      );
    } on Object {
      return false;
    }
    _theme = CipherVaultThemePreference.system;
    _accentTheme = CipherVaultAccentTheme.aegis;
    _density = CipherVaultDensity.comfortable;
    _quickModuleIds = List<String>.of(defaultQuickModuleIds);
    _collapsedHubSectionIds = <String>{};
    notifyListeners();
    return true;
  });

  Future<bool> _saveBestEffort({
    SecureKeyboardPolicy? secureKeyboardPolicy,
    bool? retainOnBlur,
    bool? contentPaste,
    bool? confirmNew,
    SecureInputMode? nextMode,
  }) async {
    try {
      final data = _settingsPayload(this, secureKeyboardPolicy);
      if (retainOnBlur != null) {
        data['retainNonSensitiveStateOnBlur'] = retainOnBlur;
      }
      if (contentPaste != null) data['allowContentPaste'] = contentPaste;
      if (confirmNew != null) {
        data['confirmNewEncryptionCredentials'] = confirmNew;
      }
      if (nextMode != null) data['pendingSecureInputMode'] = nextMode.name;
      await _settingsStore.write(data);
      return true;
    } on Object {
      // Preferences are non-sensitive and can safely fall back next launch.
      return false;
    }
  }

  void _restoreDefaults() {
    _language = CipherVaultLanguage.system;
    _theme = CipherVaultThemePreference.system;
    _accentTheme = CipherVaultAccentTheme.aegis;
    _density = CipherVaultDensity.comfortable;
    _defaultCryptoStrength = ToolboxCryptoStrength.standard;
    _defaultCryptoKeyBits = ToolboxCryptoKeyBits.bits256;
    _defaultSteganographyLocatorStrength =
        ToolboxSteganographyLocatorStrength.standard;
    _defaultPasswordVaultStrength = ToolboxPasswordVaultStrength.enhanced;
    _quickModuleIds = List<String>.of(defaultQuickModuleIds);
    _collapsedHubSectionIds = <String>{};
    _usePlatformSecureAttemptStorage = false;
    _suppressComplexCascadeNotice = false;
    _confirmNewEncryptionCredentials = false;
    _allowContentPaste = true;
    _retainNonSensitiveStateOnBlur = false;
    _secureKeyboardPolicy = const SecureKeyboardPolicy();
    _secureInputMode = SecureInputMode.flutterSecure;
    _pendingSecureInputMode = null;
  }
}

extension _SecureInputSettings on CipherVaultSettingsController {
  Future<void> _applyLoadedSecuritySettings(
    Map<String, Object?> data, {
    required SecureKeyboardProtectedRule? protectedRule,
    required SecureKeyboardProtectedLayerScope? protectedLayerScope,
    required bool forceSystemAuthGate,
  }) async {
    final rawPolicy = data['secureKeyboardPolicy'];
    if (rawPolicy is Map) {
      final decoded = SecureKeyboardPolicy.fromPublicJson(
        rawPolicy,
        protectedRule: protectedRule,
        protectedLayerScope: protectedLayerScope,
      ).sanitize();
      _secureKeyboardPolicy = forceSystemAuthGate
          ? decoded.copyWith(
              sideChannel: decoded.sideChannel.copyWith(systemAuthGate: true),
            )
          : decoded;
    }
    _secureInputMode = _enumByName(
      SecureInputMode.values,
      data['secureInputMode'],
      SecureInputMode.flutterSecure,
    );
    final pendingMode = _enumByNameOrNull(
      SecureInputMode.values,
      data['pendingSecureInputMode'],
    );
    if (pendingMode != null) {
      _secureInputMode = pendingMode;
      _pendingSecureInputMode = null;
      await _saveBestEffort();
    }
  }

  Future<bool> _verifyGateChange(Future<bool> Function()? verify) async {
    if (verify == null) return false;
    try {
      return await verify();
    } on Object {
      return false;
    }
  }
}

ToolboxCryptoKeyBits _supportedCryptoKeyBits(ToolboxCryptoKeyBits keyBits) {
  return keyBits.bits <= 256 ? keyBits : ToolboxCryptoKeyBits.bits256;
}

T _enumByName<T extends Enum>(List<T> values, Object? raw, T fallback) {
  if (raw is! String) {
    return fallback;
  }
  return values.where((value) => value.name == raw).firstOrNull ?? fallback;
}

T? _enumByNameOrNull<T extends Enum>(List<T> values, Object? raw) {
  if (raw is! String) {
    return null;
  }
  return values.where((value) => value.name == raw).firstOrNull;
}

List<String> _dedupeStringList(Object? raw) {
  if (raw is! List<Object?>) {
    return const <String>[];
  }
  final ids = <String>[];
  for (final value in raw) {
    if (value is String) {
      final id = value.trim();
      if (id.isNotEmpty && !ids.contains(id)) {
        ids.add(id);
      }
    }
  }
  return ids;
}

List<String> _sortedIds(Set<String> ids) => ids.toList(growable: false)..sort();

bool _setEquals(Set<String> a, Set<String> b) =>
    a.length == b.length && a.every(b.contains);

Map<String, Object?> _settingsPayload(
  CipherVaultSettingsController controller,
  SecureKeyboardPolicy? secureKeyboardPolicy,
) => <String, Object?>{
  'schemaVersion': 1,
  'language': controller._language.name,
  'theme': controller._theme.name,
  'accentTheme': controller._accentTheme.name,
  'density': controller._density.name,
  'defaultCryptoStrength': controller._defaultCryptoStrength.name,
  'defaultCryptoKeyBits': controller._defaultCryptoKeyBits.name,
  'defaultSteganographyLocatorStrength':
      controller._defaultSteganographyLocatorStrength.name,
  'defaultPasswordVaultStrength': controller._defaultPasswordVaultStrength.name,
  'quickModuleIds': controller._quickModuleIds,
  'collapsedHubSectionIds': _sortedIds(controller._collapsedHubSectionIds),
  'usePlatformSecureAttemptStorage':
      controller._usePlatformSecureAttemptStorage,
  'suppressComplexCascadeNotice': controller._suppressComplexCascadeNotice,
  'confirmNewEncryptionCredentials':
      controller._confirmNewEncryptionCredentials,
  'allowContentPaste': controller._allowContentPaste,
  'retainNonSensitiveStateOnBlur': controller._retainNonSensitiveStateOnBlur,
  'secureKeyboardPolicy':
      (secureKeyboardPolicy ?? controller._secureKeyboardPolicy).toPublicJson(),
  'secureInputMode': controller._secureInputMode.name,
  if (controller._pendingSecureInputMode != null)
    'pendingSecureInputMode': controller._pendingSecureInputMode!.name,
};

class CipherVaultSettingsScope
    extends InheritedNotifier<CipherVaultSettingsController> {
  const CipherVaultSettingsScope({
    super.key,
    required CipherVaultSettingsController controller,
    required super.child,
  }) : super(notifier: controller);

  static CipherVaultSettingsController of(BuildContext context) {
    final scope = context
        .dependOnInheritedWidgetOfExactType<CipherVaultSettingsScope>();
    assert(scope != null, 'CipherVaultSettingsScope is missing.');
    return scope!.notifier!;
  }

  static bool allowsContentPasteOf(BuildContext context) =>
      maybeOf(context)?.allowContentPaste ?? true;

  static CipherVaultSettingsController? maybeOf(BuildContext context) {
    return context
        .dependOnInheritedWidgetOfExactType<CipherVaultSettingsScope>()
        ?.notifier;
  }
}
