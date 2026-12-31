import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../core/security/sensitive_bytes.dart';

import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import 'toolbox_password_vault_models.dart';

/// Device-local names and lock-screen hints for password vaults.
///
/// Encrypted vault files are always addressed by the device-local [vaultId].
/// [containerVaultId] is the separately authenticated identity embedded in a
/// Password Vault v1 container and is unique within this device catalog.
/// Display names are deliberately excluded from every path decision.
final class ToolboxPasswordVaultCatalogEntry {
  const ToolboxPasswordVaultCatalogEntry({
    required this.vaultId,
    required this.containerVaultId,
    required this.displayName,
    required this.passwordHint,
  });

  final String vaultId;
  final String containerVaultId;
  final String displayName;
  final String passwordHint;
}

final class ToolboxPasswordVaultCatalogRegistration {
  const ToolboxPasswordVaultCatalogRegistration({
    required this.entry,
    required this.created,
  });

  final ToolboxPasswordVaultCatalogEntry entry;
  final bool created;
}

final class ToolboxPasswordVaultCatalogReconcileResult {
  const ToolboxPasswordVaultCatalogReconcileResult({
    required this.retainedVaultIds,
    required this.removedVaultIds,
    required this.observationComplete,
  });

  final Set<String> retainedVaultIds;
  final Set<String> removedVaultIds;
  final bool observationComplete;

  bool get metadataChanged => removedVaultIds.isNotEmpty;
}

/// A bounded, atomically replaced catalog keyed only by stable vault ids.
final class ToolboxPasswordVaultCatalogStore {
  ToolboxPasswordVaultCatalogStore({
    Future<Directory> Function()? directoryProvider,
  }) : _directoryProvider = directoryProvider ?? getApplicationSupportDirectory;

  static const int maxEntries = 256;
  static const int maxFileBytes = 256 * 1024;
  static const String _fileName = 'vault_catalog_v1.json';
  static final Map<String, Future<void>> _globalWriteTails =
      <String, Future<void>>{};

  final Future<Directory> Function() _directoryProvider;
  Future<void> _writeTail = Future<void>.value();

  Future<Map<String, ToolboxPasswordVaultCatalogEntry>> readEntries() async {
    await _writeTail;
    final file = await _catalogFile(createDirectory: false);
    await (_globalWriteTails[path.normalize(file.absolute.path)] ??
        Future<void>.value());
    return Map<String, ToolboxPasswordVaultCatalogEntry>.unmodifiable(
      await _readUnlocked(),
    );
  }

  /// Creates a new catalog identity and rejects normalized duplicate names.
  Future<ToolboxPasswordVaultCatalogEntry> create({
    required String vaultId,
    required String containerVaultId,
    required String displayName,
    required String passwordHint,
  }) {
    return _queueMutation(() async {
      final current = await _readUnlocked();
      _requireVaultId(vaultId);
      if (current.containsKey(vaultId)) {
        throw const ToolboxPasswordVaultException('Vault file is invalid.');
      }
      final entry = _validatedEntry(
        vaultId: vaultId,
        containerVaultId: containerVaultId,
        displayName: displayName,
        passwordHint: passwordHint,
      );
      _requireUniqueName(current, entry);
      _requireUniqueContainerVaultId(current, entry);
      current[vaultId] = entry;
      await _writeUnlocked(current);
      return entry;
    });
  }

  /// Registers metadata discovered after authentication.
  ///
  /// Existing local metadata wins. Historical vaults that share an embedded
  /// name are assigned a deterministic id suffix instead of reintroducing
  /// ambiguous duplicate display names.
  Future<ToolboxPasswordVaultCatalogRegistration> registerIfAbsent({
    required String vaultId,
    required String containerVaultId,
    required String preferredDisplayName,
    required String passwordHint,
  }) {
    return _queueMutation(() async {
      final current = await _readUnlocked();
      _requireVaultId(vaultId);
      final existing = current[vaultId];
      if (existing != null) {
        if (existing.containerVaultId != containerVaultId) {
          throw const ToolboxPasswordVaultException('Vault file is invalid.');
        }
        return ToolboxPasswordVaultCatalogRegistration(
          entry: existing,
          created: false,
        );
      }
      final validated = _validatedEntry(
        vaultId: vaultId,
        containerVaultId: containerVaultId,
        displayName: preferredDisplayName,
        passwordHint: passwordHint,
      );
      final entry = ToolboxPasswordVaultCatalogEntry(
        vaultId: vaultId,
        containerVaultId: validated.containerVaultId,
        displayName: _availableDisplayName(
          preferred: validated.displayName,
          vaultId: vaultId,
          current: current,
        ),
        passwordHint: validated.passwordHint,
      );
      _requireUniqueContainerVaultId(current, entry);
      current[vaultId] = entry;
      await _writeUnlocked(current);
      return ToolboxPasswordVaultCatalogRegistration(
        entry: entry,
        created: true,
      );
    });
  }

  /// Updates local display metadata without decrypting or rewriting a vault.
  Future<ToolboxPasswordVaultCatalogEntry> update({
    required String vaultId,
    required String displayName,
    required String passwordHint,
  }) {
    return _queueMutation(() async {
      final current = await _readUnlocked();
      final existing = current[vaultId];
      if (existing == null) {
        throw const ToolboxPasswordVaultException('Vault file is invalid.');
      }
      final entry = _validatedEntry(
        vaultId: vaultId,
        containerVaultId: existing.containerVaultId,
        displayName: displayName,
        passwordHint: passwordHint,
      );
      _requireUniqueName(current, entry);
      current[vaultId] = entry;
      await _writeUnlocked(current);
      return entry;
    });
  }

  Future<void> remove(String vaultId) {
    return _queueMutation(() async {
      _requireVaultId(vaultId);
      final current = await _readUnlocked();
      if (current.remove(vaultId) != null) {
        await _writeUnlocked(current);
      }
    });
  }

  /// Drops metadata only when its encrypted container is no longer present.
  /// Callers should include ids recovered from canonical file names even when
  /// a damaged file cannot currently be inspected.
  Future<void> retainVaultIds(Set<String> presentVaultIds) async {
    await reconcileVaultIds(
      observedVaultIds: presentVaultIds,
      observationComplete: true,
    );
  }

  /// Reconciles metadata against a bounded storage observation.
  ///
  /// An incomplete observation is never evidence that an encrypted target or
  /// recovery sidecar is absent, so it cannot remove catalog metadata.
  Future<ToolboxPasswordVaultCatalogReconcileResult> reconcileVaultIds({
    required Set<String> observedVaultIds,
    Set<String>? inspectedVaultIds,
    required bool observationComplete,
  }) {
    return _queueMutation(() async {
      for (final vaultId in observedVaultIds) {
        _requireVaultId(vaultId);
      }
      final current = await _readUnlocked();
      if (!observationComplete) {
        return ToolboxPasswordVaultCatalogReconcileResult(
          retainedVaultIds: Set<String>.unmodifiable(current.keys),
          removedVaultIds: const <String>{},
          observationComplete: false,
        );
      }
      final removed = current.keys
          .where(
            (vaultId) =>
                (inspectedVaultIds == null ||
                    inspectedVaultIds.contains(vaultId)) &&
                !observedVaultIds.contains(vaultId),
          )
          .toSet();
      current.removeWhere((vaultId, _) => removed.contains(vaultId));
      if (removed.isNotEmpty) {
        await _writeUnlocked(current);
      }
      return ToolboxPasswordVaultCatalogReconcileResult(
        retainedVaultIds: Set<String>.unmodifiable(current.keys),
        removedVaultIds: Set<String>.unmodifiable(removed),
        observationComplete: true,
      );
    });
  }

  Future<T> _queueMutation<T>(Future<T> Function() mutation) {
    final operation = _writeTail.then<T>((_) async {
      final file = await _catalogFile(createDirectory: false);
      final filePath = path.normalize(file.absolute.path);
      final previous = _globalWriteTails[filePath] ?? Future<void>.value();
      final globallySerialized = previous.then<T>((_) => mutation());
      final globalTail = globallySerialized.then<void>(
        (_) {},
        onError: (Object error, StackTrace stackTrace) {},
      );
      _globalWriteTails[filePath] = globalTail;
      globalTail.whenComplete(() {
        if (identical(_globalWriteTails[filePath], globalTail)) {
          _globalWriteTails.remove(filePath);
        }
      });
      return globallySerialized;
    });
    _writeTail = operation.then<void>(
      (_) {},
      onError: (Object error, StackTrace stackTrace) {},
    );
    return operation;
  }

  Future<Map<String, ToolboxPasswordVaultCatalogEntry>> _readUnlocked() async {
    final file = await _catalogFile(createDirectory: false);
    if (!await file.exists()) {
      return <String, ToolboxPasswordVaultCatalogEntry>{};
    }
    final length = await file.length();
    if (length <= 0 || length > maxFileBytes) {
      throw const ToolboxPasswordVaultException('Vault catalog is invalid.');
    }
    try {
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is! Map<String, Object?> || decoded['version'] != 1) {
        throw const FormatException('Invalid password vault catalog.');
      }
      final rawEntries = decoded['entries'];
      if (rawEntries is! List || rawEntries.length > maxEntries) {
        throw const FormatException('Invalid password vault catalog entries.');
      }
      final result = <String, ToolboxPasswordVaultCatalogEntry>{};
      for (final rawEntry in rawEntries) {
        if (rawEntry is! Map<String, Object?>) {
          throw const FormatException('Invalid password vault catalog entry.');
        }
        final vaultId = rawEntry['vaultId'];
        final containerVaultId = rawEntry['containerVaultId'];
        final displayName = rawEntry['displayName'];
        final passwordHint = rawEntry['passwordHint'];
        if (vaultId is! String ||
            containerVaultId is! String ||
            displayName is! String ||
            passwordHint is! String) {
          throw const FormatException('Invalid password vault catalog value.');
        }
        final entry = _validatedEntry(
          vaultId: vaultId,
          containerVaultId: containerVaultId,
          displayName: displayName,
          passwordHint: passwordHint,
        );
        if (result.containsKey(vaultId)) {
          throw const FormatException('Duplicate password vault catalog id.');
        }
        _requireUniqueName(result, entry);
        _requireUniqueContainerVaultId(result, entry);
        result[vaultId] = entry;
      }
      return result;
    } on ToolboxPasswordVaultException {
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultException('Vault catalog is invalid.');
    }
  }

  Future<void> _writeUnlocked(
    Map<String, ToolboxPasswordVaultCatalogEntry> entries,
  ) async {
    if (entries.length > maxEntries) {
      throw const ToolboxPasswordVaultException('Vault file is too large.');
    }
    final ordered = entries.values.toList(growable: false)
      ..sort((left, right) => left.vaultId.compareTo(right.vaultId));
    final payload = jsonEncode(<String, Object?>{
      'version': 1,
      'entries': <Map<String, Object?>>[
        for (final entry in ordered)
          <String, Object?>{
            'vaultId': entry.vaultId,
            'containerVaultId': entry.containerVaultId,
            'displayName': entry.displayName,
            'passwordHint': entry.passwordHint,
          },
      ],
    });
    final bytes = Uint8List.fromList(utf8.encode(payload));
    if (bytes.length > maxFileBytes) {
      wipeSensitiveListBestEffort(bytes);
      throw const ToolboxPasswordVaultException('Vault file is too large.');
    }
    final file = await _catalogFile(createDirectory: true);
    final temporary = File('${file.path}.tmp');
    try {
      await temporary.writeAsBytes(bytes, flush: true);
      await temporary.rename(file.path);
    } finally {
      wipeSensitiveListBestEffort(bytes);
      if (await temporary.exists()) {
        try {
          await temporary.delete();
        } on Object {
          // Best-effort cleanup; the committed catalog is never deleted here.
        }
      }
    }
  }

  Future<File> _catalogFile({required bool createDirectory}) async {
    final appDirectory = await _directoryProvider();
    final vaultDirectory = Directory(
      path.join(appDirectory.path, 'cipher_vault', 'password_vaults'),
    );
    if (createDirectory && !await vaultDirectory.exists()) {
      await vaultDirectory.create(recursive: true);
    }
    return File(path.join(vaultDirectory.path, _fileName));
  }

  ToolboxPasswordVaultCatalogEntry _validatedEntry({
    required String vaultId,
    required String containerVaultId,
    required String displayName,
    required String passwordHint,
  }) {
    _requireVaultId(vaultId);
    _requireVaultId(containerVaultId);
    final normalizedDisplayName = _cleanDisplayName(displayName);
    if (normalizedDisplayName.isEmpty ||
        normalizedDisplayName.runes.length >
            ToolboxPasswordVaultPolicy.maxVaultNameLength ||
        normalizedDisplayName.runes.any(_isControlRune)) {
      throw const ToolboxPasswordVaultException('Vault name is invalid.');
    }
    final normalizedHint = passwordHint.trim();
    if (normalizedHint.runes.length >
            ToolboxPasswordVaultPolicy.maxShortTextLength ||
        normalizedHint.runes.any((rune) => rune == 0)) {
      throw const ToolboxPasswordVaultException(
        'Vault entry text is too long.',
      );
    }
    return ToolboxPasswordVaultCatalogEntry(
      vaultId: vaultId,
      containerVaultId: containerVaultId,
      displayName: normalizedDisplayName,
      passwordHint: normalizedHint,
    );
  }

  void _requireUniqueName(
    Map<String, ToolboxPasswordVaultCatalogEntry> current,
    ToolboxPasswordVaultCatalogEntry candidate,
  ) {
    final normalized = _normalizedName(candidate.displayName);
    if (current.values.any(
      (entry) =>
          entry.vaultId != candidate.vaultId &&
          _normalizedName(entry.displayName) == normalized,
    )) {
      throw const ToolboxPasswordVaultException('Vault name already exists.');
    }
  }

  void _requireUniqueContainerVaultId(
    Map<String, ToolboxPasswordVaultCatalogEntry> current,
    ToolboxPasswordVaultCatalogEntry candidate,
  ) {
    if (current.values.any(
      (entry) =>
          entry.vaultId != candidate.vaultId &&
          entry.containerVaultId == candidate.containerVaultId,
    )) {
      throw const ToolboxPasswordVaultException(
        'Vault container identity already exists.',
      );
    }
  }

  String _availableDisplayName({
    required String preferred,
    required String vaultId,
    required Map<String, ToolboxPasswordVaultCatalogEntry> current,
  }) {
    final occupied = current.values
        .map((entry) => _normalizedName(entry.displayName))
        .toSet();
    if (!occupied.contains(_normalizedName(preferred))) {
      return preferred;
    }
    final shortId = vaultId.substring(0, 8);
    for (var attempt = 1; attempt <= maxEntries; attempt += 1) {
      final suffix = attempt == 1 ? ' · $shortId' : ' · $shortId-$attempt';
      final maximumBaseRunes =
          ToolboxPasswordVaultPolicy.maxVaultNameLength - suffix.runes.length;
      final base = String.fromCharCodes(
        preferred.runes.take(maximumBaseRunes.clamp(1, preferred.runes.length)),
      );
      final candidate = '$base$suffix';
      if (!occupied.contains(_normalizedName(candidate))) {
        return candidate;
      }
    }
    throw const ToolboxPasswordVaultException('Vault name already exists.');
  }

  String _cleanDisplayName(String value) =>
      value.trim().replaceAll(RegExp(r'\s+'), ' ');

  String _normalizedName(String value) =>
      _cleanDisplayName(value).toLowerCase();

  bool _isControlRune(int rune) => rune < 0x20 || rune == 0x7f;

  void _requireVaultId(String vaultId) {
    if (!RegExp(r'^[A-Za-z0-9_-]{22}$').hasMatch(vaultId)) {
      throw const ToolboxPasswordVaultException('Vault file is invalid.');
    }
  }
}
