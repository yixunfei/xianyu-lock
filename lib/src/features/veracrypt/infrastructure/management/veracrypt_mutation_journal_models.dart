import 'package:meta/meta.dart';

enum ToolboxVeraCryptMutationKind {
  create,
  replace,
  rename,
  move,
  delete,
  createDirectory,
  deleteDirectory,
}

enum ToolboxVeraCryptMutationStatus {
  prepared,
  committing,
  verificationRequired,
}

enum ToolboxVeraCryptMutationJournalIssueKind {
  damaged,
  unsafe,
  ioFailure,
  recordLimitExceeded,
}

extension ToolboxVeraCryptMutationKindCodec on ToolboxVeraCryptMutationKind {
  static ToolboxVeraCryptMutationKind parse(String value) {
    return ToolboxVeraCryptMutationKind.values.firstWhere(
      (candidate) => candidate.name == value,
      orElse: () =>
          throw const FormatException('VeraCrypt mutation kind is invalid.'),
    );
  }
}

extension ToolboxVeraCryptMutationStatusCodec
    on ToolboxVeraCryptMutationStatus {
  static ToolboxVeraCryptMutationStatus parse(String value) {
    return ToolboxVeraCryptMutationStatus.values.firstWhere(
      (candidate) => candidate.name == value,
      orElse: () =>
          throw const FormatException('VeraCrypt mutation status is invalid.'),
    );
  }
}

@immutable
final class ToolboxVeraCryptContainerIdentity {
  const ToolboxVeraCryptContainerIdentity({
    required this.volumeSerial,
    required this.fileId,
    required this.originalLength,
    required this.headerFingerprint,
  });

  static final RegExp fileIdPattern = RegExp(
    r'^(?:[0-9a-f]{16}|[0-9a-f]{32})$',
  );
  static final RegExp volumeSerialPattern = RegExp(r'^[0-9a-f]{16}$');
  static final RegExp sha256Pattern = RegExp(r'^[0-9a-f]{64}$');
  static const int maximumSafeInteger = 0x1fffffffffffff;
  static const Set<String> _jsonKeys = <String>{
    'volumeSerial',
    'fileId',
    'originalLength',
    'headerFingerprint',
  };

  final String volumeSerial;
  final String fileId;
  final int originalLength;
  final String headerFingerprint;

  void validate() {
    if (!volumeSerialPattern.hasMatch(volumeSerial)) {
      throw const FormatException(
        'VeraCrypt container volume serial is invalid.',
      );
    }
    if (!fileIdPattern.hasMatch(fileId)) {
      throw const FormatException('VeraCrypt container file id is invalid.');
    }
    if (originalLength < 0 || originalLength > maximumSafeInteger) {
      throw const FormatException(
        'VeraCrypt container original length is invalid.',
      );
    }
    if (!sha256Pattern.hasMatch(headerFingerprint)) {
      throw const FormatException(
        'VeraCrypt container header fingerprint is invalid.',
      );
    }
  }

  Map<String, Object?> toJson() {
    validate();
    return <String, Object?>{
      'volumeSerial': volumeSerial,
      'fileId': fileId,
      'originalLength': originalLength,
      'headerFingerprint': headerFingerprint,
    };
  }

  factory ToolboxVeraCryptContainerIdentity.fromJson(
    Map<String, Object?> json,
  ) {
    _requireExactKeys(json, _jsonKeys, 'container identity');
    final identity = ToolboxVeraCryptContainerIdentity(
      volumeSerial: _string(json, 'volumeSerial'),
      fileId: _string(json, 'fileId'),
      originalLength: _integer(json, 'originalLength'),
      headerFingerprint: _string(json, 'headerFingerprint'),
    );
    identity.validate();
    return identity;
  }

  @override
  bool operator ==(Object other) {
    return other is ToolboxVeraCryptContainerIdentity &&
        other.volumeSerial == volumeSerial &&
        other.fileId == fileId &&
        other.originalLength == originalLength &&
        other.headerFingerprint == headerFingerprint;
  }

  @override
  int get hashCode =>
      Object.hash(volumeSerial, fileId, originalLength, headerFingerprint);
}

@immutable
final class ToolboxVeraCryptMutationJournalEntry {
  ToolboxVeraCryptMutationJournalEntry({
    required this.operationId,
    required this.generation,
    required this.identity,
    required this.kind,
    required this.status,
    required this.parentDirectoryCluster,
    required List<int> oldEntryOffsets,
    required List<int> newEntryOffsets,
    required this.createdMicrosUtc,
    required this.updatedMicrosUtc,
    this.destinationParentDirectoryCluster,
    this.firstCluster,
    this.contentLength,
    this.contentSha256,
  }) : oldEntryOffsets = List<int>.unmodifiable(oldEntryOffsets),
       newEntryOffsets = List<int>.unmodifiable(newEntryOffsets);

  static const int formatVersion = 1;
  static final RegExp operationIdPattern = RegExp(r'^[A-Za-z0-9_-]{22}$');
  static const Set<String> _jsonKeys = <String>{
    'formatVersion',
    'operationId',
    'generation',
    'identity',
    'kind',
    'status',
    'parentDirectoryCluster',
    'destinationParentDirectoryCluster',
    'oldEntryOffsets',
    'newEntryOffsets',
    'firstCluster',
    'contentLength',
    'contentSha256',
    'createdMicrosUtc',
    'updatedMicrosUtc',
  };

  final String operationId;
  final int generation;
  final ToolboxVeraCryptContainerIdentity identity;
  final ToolboxVeraCryptMutationKind kind;
  final ToolboxVeraCryptMutationStatus status;
  final int parentDirectoryCluster;
  final int? destinationParentDirectoryCluster;
  final List<int> oldEntryOffsets;
  final List<int> newEntryOffsets;
  final int? firstCluster;
  final int? contentLength;
  final String? contentSha256;
  final int createdMicrosUtc;
  final int updatedMicrosUtc;

  ToolboxVeraCryptMutationJournalEntry copyWith({
    int? generation,
    ToolboxVeraCryptMutationStatus? status,
    int? destinationParentDirectoryCluster,
    List<int>? oldEntryOffsets,
    List<int>? newEntryOffsets,
    int? firstCluster,
    int? contentLength,
    String? contentSha256,
    int? updatedMicrosUtc,
  }) {
    return ToolboxVeraCryptMutationJournalEntry(
      operationId: operationId,
      generation: generation ?? this.generation,
      identity: identity,
      kind: kind,
      status: status ?? this.status,
      parentDirectoryCluster: parentDirectoryCluster,
      destinationParentDirectoryCluster:
          destinationParentDirectoryCluster ??
          this.destinationParentDirectoryCluster,
      oldEntryOffsets: oldEntryOffsets ?? this.oldEntryOffsets,
      newEntryOffsets: newEntryOffsets ?? this.newEntryOffsets,
      firstCluster: firstCluster ?? this.firstCluster,
      contentLength: contentLength ?? this.contentLength,
      contentSha256: contentSha256 ?? this.contentSha256,
      createdMicrosUtc: createdMicrosUtc,
      updatedMicrosUtc: updatedMicrosUtc ?? this.updatedMicrosUtc,
    );
  }

  void validate() {
    identity.validate();
    if (!operationIdPattern.hasMatch(operationId) ||
        generation < 0 ||
        generation > ToolboxVeraCryptContainerIdentity.maximumSafeInteger) {
      throw const FormatException('VeraCrypt mutation identity is invalid.');
    }
    _validateSafeInteger(parentDirectoryCluster, 'parent cluster');
    final destination = destinationParentDirectoryCluster;
    if (destination != null) {
      _validateSafeInteger(destination, 'destination parent cluster');
    }
    _validateOffsets(oldEntryOffsets);
    _validateOffsets(newEntryOffsets);
    final cluster = firstCluster;
    if (cluster != null) {
      _validateSafeInteger(cluster, 'first cluster');
    }
    _validateContentMetadata();
    if (createdMicrosUtc <= 0 ||
        createdMicrosUtc >
            ToolboxVeraCryptContainerIdentity.maximumSafeInteger ||
        updatedMicrosUtc < createdMicrosUtc ||
        updatedMicrosUtc >
            ToolboxVeraCryptContainerIdentity.maximumSafeInteger) {
      throw const FormatException('VeraCrypt mutation time is invalid.');
    }
  }

  Map<String, Object?> toJson() {
    validate();
    return <String, Object?>{
      'formatVersion': formatVersion,
      'operationId': operationId,
      'generation': generation,
      'identity': identity.toJson(),
      'kind': kind.name,
      'status': status.name,
      'parentDirectoryCluster': parentDirectoryCluster,
      'destinationParentDirectoryCluster': destinationParentDirectoryCluster,
      'oldEntryOffsets': oldEntryOffsets,
      'newEntryOffsets': newEntryOffsets,
      'firstCluster': firstCluster,
      'contentLength': contentLength,
      'contentSha256': contentSha256,
      'createdMicrosUtc': createdMicrosUtc,
      'updatedMicrosUtc': updatedMicrosUtc,
    };
  }

  factory ToolboxVeraCryptMutationJournalEntry.fromJson(
    Map<String, Object?> json,
  ) {
    _requireExactKeys(json, _jsonKeys, 'mutation entry');
    if (_integer(json, 'formatVersion') != formatVersion) {
      throw const FormatException('VeraCrypt mutation version is invalid.');
    }
    final rawIdentity = json['identity'];
    if (rawIdentity is! Map<String, Object?>) {
      throw const FormatException(
        'VeraCrypt mutation container identity is invalid.',
      );
    }
    final entry = ToolboxVeraCryptMutationJournalEntry(
      operationId: _string(json, 'operationId'),
      generation: _integer(json, 'generation'),
      identity: ToolboxVeraCryptContainerIdentity.fromJson(rawIdentity),
      kind: ToolboxVeraCryptMutationKindCodec.parse(_string(json, 'kind')),
      status: ToolboxVeraCryptMutationStatusCodec.parse(
        _string(json, 'status'),
      ),
      parentDirectoryCluster: _integer(json, 'parentDirectoryCluster'),
      destinationParentDirectoryCluster: _nullableInteger(
        json,
        'destinationParentDirectoryCluster',
      ),
      oldEntryOffsets: _integerList(json, 'oldEntryOffsets'),
      newEntryOffsets: _integerList(json, 'newEntryOffsets'),
      firstCluster: _nullableInteger(json, 'firstCluster'),
      contentLength: _nullableInteger(json, 'contentLength'),
      contentSha256: _nullableString(json, 'contentSha256'),
      createdMicrosUtc: _integer(json, 'createdMicrosUtc'),
      updatedMicrosUtc: _integer(json, 'updatedMicrosUtc'),
    );
    entry.validate();
    return entry;
  }

  void _validateContentMetadata() {
    final length = contentLength;
    final digest = contentSha256;
    if (length == null && digest == null) {
      return;
    }
    if (length == null ||
        length < 0 ||
        length > ToolboxVeraCryptContainerIdentity.maximumSafeInteger ||
        (digest != null &&
            !ToolboxVeraCryptContainerIdentity.sha256Pattern.hasMatch(
              digest,
            ))) {
      throw const FormatException(
        'VeraCrypt mutation content metadata is invalid.',
      );
    }
  }
}

@immutable
final class ToolboxVeraCryptMutationJournalIssue {
  const ToolboxVeraCryptMutationJournalIssue({
    required this.kind,
    this.operationId,
  });

  final ToolboxVeraCryptMutationJournalIssueKind kind;
  final String? operationId;
}

@immutable
final class ToolboxVeraCryptMutationJournalInspection {
  ToolboxVeraCryptMutationJournalInspection({
    required List<ToolboxVeraCryptMutationJournalEntry> records,
    required List<ToolboxVeraCryptMutationJournalIssue> issues,
  }) : records = List<ToolboxVeraCryptMutationJournalEntry>.unmodifiable(
         records,
       ),
       issues = List<ToolboxVeraCryptMutationJournalIssue>.unmodifiable(issues);

  final List<ToolboxVeraCryptMutationJournalEntry> records;
  final List<ToolboxVeraCryptMutationJournalIssue> issues;
}

void _validateOffsets(List<int> values) {
  if (values.length > 21) {
    throw const FormatException(
      'VeraCrypt mutation entry offsets are invalid.',
    );
  }
  var previous = -1;
  for (final value in values) {
    _validateSafeInteger(value, 'entry offset');
    if (value <= previous) {
      throw const FormatException(
        'VeraCrypt mutation entry offsets are invalid.',
      );
    }
    previous = value;
  }
}

void _validateSafeInteger(int value, String field) {
  if (value < 0 ||
      value > ToolboxVeraCryptContainerIdentity.maximumSafeInteger) {
    throw FormatException('VeraCrypt mutation $field is invalid.');
  }
}

void _requireExactKeys(
  Map<String, Object?> json,
  Set<String> expected,
  String subject,
) {
  if (json.length != expected.length ||
      !json.keys.toSet().containsAll(expected)) {
    throw FormatException('VeraCrypt $subject schema is invalid.');
  }
}

String _string(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value is! String) {
    throw FormatException('VeraCrypt mutation field $key is invalid.');
  }
  return value;
}

String? _nullableString(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value == null || value is String) {
    return value as String?;
  }
  throw FormatException('VeraCrypt mutation field $key is invalid.');
}

int _integer(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value is! int) {
    throw FormatException('VeraCrypt mutation field $key is invalid.');
  }
  return value;
}

int? _nullableInteger(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value == null || value is int) {
    return value as int?;
  }
  throw FormatException('VeraCrypt mutation field $key is invalid.');
}

List<int> _integerList(Map<String, Object?> json, String key) {
  final value = json[key];
  if (value is! List<Object?> || value.any((item) => item is! int)) {
    throw FormatException('VeraCrypt mutation field $key is invalid.');
  }
  return List<int>.unmodifiable(value.cast<int>());
}
