import '../fat32/veracrypt_fat32_entries.dart';
import '../fat32/veracrypt_fat32_types.dart';
import '../service/veracrypt_contracts.dart';

enum ToolboxVeraCryptWorkspaceStatus {
  ready,
  dirty,
  committing,
  cleanupPending,
  conflict,
  expired,
}

extension ToolboxVeraCryptWorkspaceStatusInfo
    on ToolboxVeraCryptWorkspaceStatus {
  String get id => name;

  static ToolboxVeraCryptWorkspaceStatus parse(String value) {
    return ToolboxVeraCryptWorkspaceStatus.values.firstWhere(
      (status) => status.name == value,
      orElse: () =>
          throw const FormatException('VeraCrypt workspace status is invalid.'),
    );
  }
}

enum ToolboxVeraCryptWorkspaceChangeStatus {
  unchanged,
  dirty,
  missingStage,
  expired,
}

enum ToolboxVeraCryptWorkspaceCommitStatus {
  committed,
  unchanged,
  unlockFailed,
  conflict,
  indeterminate,
  cleanupPending,
  expired,
}

final class ToolboxVeraCryptWorkspaceManifest {
  const ToolboxVeraCryptWorkspaceManifest({
    required this.workspaceId,
    required this.generation,
    required this.stageFileName,
    required this.displayName,
    required this.mimeType,
    required this.pathSegments,
    required this.directoryCluster,
    required this.shortEntryOffset,
    required this.slotOffsets,
    required this.entryAttributes,
    required this.entryFirstCluster,
    required this.baselineSize,
    required this.baselineSha256,
    required this.containerSize,
    required this.containerModifiedMicrosUtc,
    required this.containerHeaderFingerprint,
    required this.headerWindowKind,
    required this.volumeTarget,
    required this.createdMicrosUtc,
    required this.updatedMicrosUtc,
    required this.expiresMicrosUtc,
    required this.status,
    required this.providerEnabled,
    this.pendingSize,
    this.pendingSha256,
  });

  static const int formatVersion = 1;
  static final RegExp workspaceIdPattern = RegExp(r'^[A-Za-z0-9_-]{22}$');
  static final RegExp sha256Pattern = RegExp(r'^[0-9a-f]{64}$');

  final String workspaceId;
  final int generation;
  final String stageFileName;
  final String displayName;
  final String mimeType;
  final List<String> pathSegments;
  final int directoryCluster;
  final int shortEntryOffset;
  final List<int> slotOffsets;
  final int entryAttributes;
  final int entryFirstCluster;
  final int baselineSize;
  final String baselineSha256;
  final int containerSize;
  final int containerModifiedMicrosUtc;
  final String containerHeaderFingerprint;
  final ToolboxVeraCryptHeaderWindowKind headerWindowKind;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final int createdMicrosUtc;
  final int updatedMicrosUtc;
  final int expiresMicrosUtc;
  final ToolboxVeraCryptWorkspaceStatus status;
  final bool providerEnabled;
  final int? pendingSize;
  final String? pendingSha256;

  bool get hasPendingCommit => pendingSize != null && pendingSha256 != null;

  bool get isExpired =>
      DateTime.now().toUtc().microsecondsSinceEpoch >= expiresMicrosUtc;

  ToolboxVeraCryptFat32Entry toBaselineEntry() {
    return ToolboxVeraCryptFat32Entry(
      name: displayName,
      longName: '',
      isDirectory: false,
      size: baselineSize,
      firstCluster: entryFirstCluster,
      attributes: entryAttributes,
      location: ToolboxVeraCryptFat32EntryLocation(
        directoryCluster: directoryCluster,
        shortEntryOffset: shortEntryOffset,
        slotOffsets: List<int>.unmodifiable(slotOffsets),
      ),
    );
  }

  ToolboxVeraCryptWorkspaceManifest copyWith({
    int? generation,
    int? entryFirstCluster,
    int? baselineSize,
    String? baselineSha256,
    int? containerSize,
    int? containerModifiedMicrosUtc,
    String? containerHeaderFingerprint,
    int? updatedMicrosUtc,
    int? expiresMicrosUtc,
    ToolboxVeraCryptWorkspaceStatus? status,
    bool? providerEnabled,
    int? pendingSize,
    String? pendingSha256,
    bool clearPending = false,
  }) {
    return ToolboxVeraCryptWorkspaceManifest(
      workspaceId: workspaceId,
      generation: generation ?? this.generation,
      stageFileName: stageFileName,
      displayName: displayName,
      mimeType: mimeType,
      pathSegments: pathSegments,
      directoryCluster: directoryCluster,
      shortEntryOffset: shortEntryOffset,
      slotOffsets: slotOffsets,
      entryAttributes: entryAttributes,
      entryFirstCluster: entryFirstCluster ?? this.entryFirstCluster,
      baselineSize: baselineSize ?? this.baselineSize,
      baselineSha256: baselineSha256 ?? this.baselineSha256,
      containerSize: containerSize ?? this.containerSize,
      containerModifiedMicrosUtc:
          containerModifiedMicrosUtc ?? this.containerModifiedMicrosUtc,
      containerHeaderFingerprint:
          containerHeaderFingerprint ?? this.containerHeaderFingerprint,
      headerWindowKind: headerWindowKind,
      volumeTarget: volumeTarget,
      createdMicrosUtc: createdMicrosUtc,
      updatedMicrosUtc: updatedMicrosUtc ?? this.updatedMicrosUtc,
      expiresMicrosUtc: expiresMicrosUtc ?? this.expiresMicrosUtc,
      status: status ?? this.status,
      providerEnabled: providerEnabled ?? this.providerEnabled,
      pendingSize: clearPending ? null : pendingSize ?? this.pendingSize,
      pendingSha256: clearPending ? null : pendingSha256 ?? this.pendingSha256,
    );
  }

  Map<String, Object?> toJson() {
    return <String, Object?>{
      'formatVersion': formatVersion,
      'workspaceId': workspaceId,
      'generation': generation,
      'stageFileName': stageFileName,
      'displayName': displayName,
      'mimeType': mimeType,
      'pathSegments': pathSegments,
      'directoryCluster': directoryCluster,
      'shortEntryOffset': shortEntryOffset,
      'slotOffsets': slotOffsets,
      'entryAttributes': entryAttributes,
      'entryFirstCluster': entryFirstCluster,
      'baselineSize': baselineSize,
      'baselineSha256': baselineSha256,
      'containerSize': containerSize,
      'containerModifiedMicrosUtc': containerModifiedMicrosUtc,
      'containerHeaderFingerprint': containerHeaderFingerprint,
      'headerWindowKind': headerWindowKind.id,
      'volumeTarget': volumeTarget.name,
      'createdMicrosUtc': createdMicrosUtc,
      'updatedMicrosUtc': updatedMicrosUtc,
      'expiresMicrosUtc': expiresMicrosUtc,
      'status': status.id,
      'providerEnabled': providerEnabled,
      'pendingSize': pendingSize,
      'pendingSha256': pendingSha256,
    };
  }

  factory ToolboxVeraCryptWorkspaceManifest.fromJson(
    Map<String, Object?> json,
  ) {
    final manifest = ToolboxVeraCryptWorkspaceManifest(
      workspaceId: _string(json, 'workspaceId'),
      generation: _integer(json, 'generation'),
      stageFileName: _string(json, 'stageFileName'),
      displayName: _string(json, 'displayName'),
      mimeType: _string(json, 'mimeType'),
      pathSegments: _stringList(json, 'pathSegments'),
      directoryCluster: _integer(json, 'directoryCluster'),
      shortEntryOffset: _integer(json, 'shortEntryOffset'),
      slotOffsets: _integerList(json, 'slotOffsets'),
      entryAttributes: _integer(json, 'entryAttributes'),
      entryFirstCluster: _integer(json, 'entryFirstCluster'),
      baselineSize: _integer(json, 'baselineSize'),
      baselineSha256: _string(json, 'baselineSha256'),
      containerSize: _integer(json, 'containerSize'),
      containerModifiedMicrosUtc: _integer(json, 'containerModifiedMicrosUtc'),
      containerHeaderFingerprint: _string(json, 'containerHeaderFingerprint'),
      headerWindowKind: _parseHeaderWindowKind(
        _string(json, 'headerWindowKind'),
      ),
      volumeTarget: _parseVolumeTarget(_string(json, 'volumeTarget')),
      createdMicrosUtc: _integer(json, 'createdMicrosUtc'),
      updatedMicrosUtc: _integer(json, 'updatedMicrosUtc'),
      expiresMicrosUtc: _integer(json, 'expiresMicrosUtc'),
      status: ToolboxVeraCryptWorkspaceStatusInfo.parse(
        _string(json, 'status'),
      ),
      providerEnabled: _boolean(json, 'providerEnabled'),
      pendingSize: _nullableInteger(json, 'pendingSize'),
      pendingSha256: _nullableString(json, 'pendingSha256'),
    );
    if (_integer(json, 'formatVersion') != formatVersion) {
      throw const FormatException('VeraCrypt workspace version is invalid.');
    }
    manifest.validate();
    return manifest;
  }

  void validate() {
    if (!workspaceIdPattern.hasMatch(workspaceId) || generation < 0) {
      throw const FormatException('VeraCrypt workspace identity is invalid.');
    }
    _validateLeaf(stageFileName);
    _validateText(displayName, maximumCodeUnits: 255);
    _validateText(mimeType, maximumCodeUnits: 127);
    if (pathSegments.length > 64) {
      throw const FormatException('VeraCrypt workspace path is too deep.');
    }
    for (final segment in pathSegments) {
      _validateText(segment, maximumCodeUnits: 255);
    }
    if (directoryCluster < 0 ||
        shortEntryOffset < 0 ||
        slotOffsets.isEmpty ||
        slotOffsets.length > 21 ||
        slotOffsets.last != shortEntryOffset ||
        slotOffsets.any((offset) => offset < 0) ||
        entryAttributes < 0 ||
        entryAttributes > 0xff ||
        entryFirstCluster < 0 ||
        baselineSize < 0 ||
        containerSize <= 0) {
      throw const FormatException('VeraCrypt workspace entry is invalid.');
    }
    if (!sha256Pattern.hasMatch(baselineSha256) ||
        !sha256Pattern.hasMatch(containerHeaderFingerprint)) {
      throw const FormatException('VeraCrypt workspace digest is invalid.');
    }
    if (createdMicrosUtc <= 0 ||
        updatedMicrosUtc < createdMicrosUtc ||
        expiresMicrosUtc <= createdMicrosUtc) {
      throw const FormatException('VeraCrypt workspace time is invalid.');
    }
    final pendingPairValid = pendingSize == null && pendingSha256 == null;
    final pendingCommitValid =
        pendingSize != null &&
        pendingSize! >= 0 &&
        pendingSha256 != null &&
        sha256Pattern.hasMatch(pendingSha256!) &&
        (status == ToolboxVeraCryptWorkspaceStatus.committing ||
            status == ToolboxVeraCryptWorkspaceStatus.cleanupPending ||
            status == ToolboxVeraCryptWorkspaceStatus.conflict);
    if (!pendingPairValid && !pendingCommitValid) {
      throw const FormatException('VeraCrypt pending commit is invalid.');
    }
  }

  static String _string(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is! String) {
      throw FormatException('VeraCrypt workspace field $key is invalid.');
    }
    return value;
  }

  static String? _nullableString(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value == null || value is String) {
      return value as String?;
    }
    throw FormatException('VeraCrypt workspace field $key is invalid.');
  }

  static int _integer(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is! int) {
      throw FormatException('VeraCrypt workspace field $key is invalid.');
    }
    return value;
  }

  static int? _nullableInteger(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value == null || value is int) {
      return value as int?;
    }
    throw FormatException('VeraCrypt workspace field $key is invalid.');
  }

  static bool _boolean(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is! bool) {
      throw FormatException('VeraCrypt workspace field $key is invalid.');
    }
    return value;
  }

  static List<String> _stringList(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is! List<Object?> || value.any((item) => item is! String)) {
      throw FormatException('VeraCrypt workspace field $key is invalid.');
    }
    return List<String>.unmodifiable(value.cast<String>());
  }

  static List<int> _integerList(Map<String, Object?> json, String key) {
    final value = json[key];
    if (value is! List<Object?> || value.any((item) => item is! int)) {
      throw FormatException('VeraCrypt workspace field $key is invalid.');
    }
    return List<int>.unmodifiable(value.cast<int>());
  }

  static ToolboxVeraCryptHeaderWindowKind _parseHeaderWindowKind(String value) {
    return ToolboxVeraCryptHeaderWindowKind.values.firstWhere(
      (kind) => kind.id == value,
      orElse: () => throw const FormatException(
        'VeraCrypt workspace header kind is invalid.',
      ),
    );
  }

  static ToolboxVeraCryptVolumeTarget _parseVolumeTarget(String value) {
    return ToolboxVeraCryptVolumeTarget.values.firstWhere(
      (target) => target.name == value,
      orElse: () => throw const FormatException(
        'VeraCrypt workspace volume target is invalid.',
      ),
    );
  }

  static void _validateLeaf(String value) {
    _validateText(value, maximumCodeUnits: 255);
    if (value == '.' ||
        value == '..' ||
        value.contains('/') ||
        value.contains(r'\')) {
      throw const FormatException('VeraCrypt workspace leaf is invalid.');
    }
  }

  static void _validateText(String value, {required int maximumCodeUnits}) {
    if (value.isEmpty || value.length > maximumCodeUnits) {
      throw const FormatException('VeraCrypt workspace text is invalid.');
    }
    for (final codeUnit in value.codeUnits) {
      if (codeUnit == 0 || codeUnit < 0x20 || codeUnit == 0x7f) {
        throw const FormatException('VeraCrypt workspace text is invalid.');
      }
    }
  }
}

final class ToolboxVeraCryptWorkspace {
  const ToolboxVeraCryptWorkspace({
    required this.manifest,
    required this.stagePath,
  });

  final ToolboxVeraCryptWorkspaceManifest manifest;
  final String stagePath;
}

final class ToolboxVeraCryptWorkspaceChangeResult {
  const ToolboxVeraCryptWorkspaceChangeResult({
    required this.status,
    required this.manifest,
    required this.currentSize,
    required this.currentSha256,
  });

  final ToolboxVeraCryptWorkspaceChangeStatus status;
  final ToolboxVeraCryptWorkspaceManifest manifest;
  final int currentSize;
  final String currentSha256;
}

final class ToolboxVeraCryptWorkspaceCommitResult {
  const ToolboxVeraCryptWorkspaceCommitResult({
    required this.status,
    required this.manifest,
    this.sessionStatus,
    this.cleanupPending = false,
  });

  final ToolboxVeraCryptWorkspaceCommitStatus status;
  final ToolboxVeraCryptWorkspaceManifest manifest;
  final ToolboxVeraCryptSessionStatus? sessionStatus;
  final bool cleanupPending;

  /// A committed snapshot can already be older than the editor's next save.
  /// The live stage still needs a final check before removal.
  bool get canAttemptCleanup =>
      (status == ToolboxVeraCryptWorkspaceCommitStatus.committed ||
          status == ToolboxVeraCryptWorkspaceCommitStatus.unchanged) &&
      !cleanupPending &&
      !manifest.hasPendingCommit &&
      manifest.status == ToolboxVeraCryptWorkspaceStatus.ready;
}
