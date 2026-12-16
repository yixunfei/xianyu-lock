import 'dart:typed_data';

extension type const ToolboxPublicShareProviderId(String value) {
  static const ToolboxPublicShareProviderId uguu = ToolboxPublicShareProviderId(
    'uguu',
  );
  static const ToolboxPublicShareProviderId filebin =
      ToolboxPublicShareProviderId('filebin');

  static const List<ToolboxPublicShareProviderId> values =
      <ToolboxPublicShareProviderId>[uguu, filebin];

  String get name => value;
}

enum ToolboxPublicSpaceVisibility { publicAnonymous, privateAuthenticated }

enum ToolboxPublicShareFailureKind {
  unknown,
  invalidPayload,
  uploadLimit,
  sourceChanged,
  transport,
  rejected,
  invalidResponse,
}

final class ToolboxPublicShareProviderInfo {
  const ToolboxPublicShareProviderInfo({
    required this.id,
    required this.labelKey,
    required this.descriptionKey,
    required this.retentionPolicyKey,
    required this.networkNoticeKey,
    required this.host,
    required this.maxUploadBytes,
    required this.maxDownloadBytes,
    required this.expiryHint,
    required this.website,
    this.visibility = ToolboxPublicSpaceVisibility.publicAnonymous,
  });

  final ToolboxPublicShareProviderId id;
  final String labelKey;
  final String descriptionKey;
  final String retentionPolicyKey;
  final String networkNoticeKey;
  final String host;
  final int? maxUploadBytes;
  final int maxDownloadBytes;
  final String expiryHint;
  final Uri website;
  final ToolboxPublicSpaceVisibility visibility;
}

final class ToolboxPublicSharePayload {
  const ToolboxPublicSharePayload.bytes({
    required this.fileName,
    required this.sizeBytes,
    required Uint8List bytes,
    this.mediaType,
  }) : _source = (bytes: bytes, stream: null);

  const ToolboxPublicSharePayload.stream({
    required this.fileName,
    required this.sizeBytes,
    required Stream<List<int>> Function() stream,
    this.mediaType,
  }) : _source = (bytes: null, stream: stream);

  final String fileName;
  final int sizeBytes;
  final ({Uint8List? bytes, Stream<List<int>> Function()? stream}) _source;
  final String? mediaType;

  Uint8List? get bytes => _source.bytes;

  Stream<List<int>> Function()? get stream => _source.stream;

  Stream<List<int>> openStream() {
    final source = _source.stream;
    if (source != null) {
      return source();
    }
    return Stream<List<int>>.value(_source.bytes!);
  }
}

final class ToolboxPublicShareResult {
  const ToolboxPublicShareResult({
    required this.provider,
    required this.url,
    required this.name,
    this.sizeBytes,
    this.expiry,
    this.hash = '',
  });

  final ToolboxPublicShareProviderId provider;
  final Uri url;
  final String name;
  final int? sizeBytes;
  final String? expiry;
  final String hash;
}

class ToolboxPublicShareCancellationToken {
  bool _cancelled = false;
  final Set<void Function()> _listeners = <void Function()>{};

  bool get isCancelled => _cancelled;

  void cancel() {
    if (_cancelled) {
      return;
    }
    _cancelled = true;
    final listeners = List<void Function()>.of(_listeners);
    _listeners.clear();
    for (final listener in listeners) {
      listener();
    }
  }

  void throwIfCancelled() {
    if (_cancelled) {
      throw const ToolboxPublicShareCancelledException();
    }
  }

  void Function() listen(void Function() listener) {
    if (_cancelled) {
      listener();
      return () {};
    }
    _listeners.add(listener);
    return () => _listeners.remove(listener);
  }
}

class ToolboxPublicShareCancelledException implements Exception {
  const ToolboxPublicShareCancelledException();

  @override
  String toString() => 'Public-space transfer cancelled.';
}

class ToolboxPublicShareException implements Exception {
  const ToolboxPublicShareException(
    this.message, {
    this.kind = ToolboxPublicShareFailureKind.unknown,
    this.statusCode,
    this.technicalDetails,
  });

  final String message;
  final ToolboxPublicShareFailureKind kind;
  final int? statusCode;
  final String? technicalDetails;

  @override
  String toString() => message;
}
