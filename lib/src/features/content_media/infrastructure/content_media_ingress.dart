import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:path/path.dart' as path;

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_content_media_codec_service.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../domain/content_media_limits.dart';

const int _maximumIngressEvents = 131072;
const int _maximumNetworkEvents = 65536;
const int _maximumProviderPathCodeUnits = 4096;

Future<void> abortContentMediaNetworkResponse(
  HttpClientResponse response,
) async {
  try {
    final socket = await response.detachSocket();
    socket.destroy();
  } on Object {
    final subscription = response.listen((_) {});
    try {
      await subscription.cancel().timeout(contentMediaProviderCleanupTimeout);
    } on Object {
      // Hostile response cleanup is bounded and best-effort.
    }
  }
}

final class ContentMediaIoAbortHandle {
  bool _cancelled = false;
  final Completer<void> _cancelledSignal = Completer<void>();
  final Set<FutureOr<void> Function()> _aborters =
      <FutureOr<void> Function()>{};

  bool get isCancelled => _cancelled;
  Future<void> get whenCancelled => _cancelledSignal.future;

  void ensureActive() {
    if (_cancelled) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  void Function() add(FutureOr<void> Function() aborter) {
    if (_cancelled) {
      unawaited(Future<void>.sync(aborter));
      return () {};
    }
    _aborters.add(aborter);
    return () => _aborters.remove(aborter);
  }

  void cancel() {
    if (_cancelled) {
      return;
    }
    _cancelled = true;
    if (!_cancelledSignal.isCompleted) {
      _cancelledSignal.complete();
    }
    final aborters = List<FutureOr<void> Function()>.of(_aborters);
    _aborters.clear();
    for (final aborter in aborters) {
      unawaited(Future<void>.sync(aborter));
    }
  }
}

Future<Uint8List> readContentMediaNetworkResponseBounded(
  HttpClientResponse response, {
  required int maxBytes,
  required Duration totalTimeout,
  required ContentMediaIoAbortHandle abortHandle,
}) async {
  return _readContentMediaStreamBounded(
    response,
    maxBytes: maxBytes,
    maximumEvents: _maximumNetworkEvents,
    totalTimeout: totalTimeout,
    idleTimeout: contentMediaNetworkImageIdleTimeout,
    abortHandle: abortHandle,
    emptyMessage: 'Network image response is empty.',
    oversizedMessage: 'Network image is too large.',
    timeoutMessage: 'Network image response timed out.',
  );
}

Future<Uint8List> readContentMediaIngressStreamForTesting(
  Stream<List<int>> stream, {
  required int maxBytes,
  int maximumEvents = _maximumNetworkEvents,
  Duration totalTimeout = const Duration(seconds: 2),
  Duration idleTimeout = const Duration(milliseconds: 200),
  Duration cleanupTimeout = contentMediaProviderCleanupTimeout,
  Future<void>? cancelSignal,
  void Function(Uint8List)? onOwnedChunk,
}) {
  if (maximumEvents <= 0 || maximumEvents > _maximumIngressEvents) {
    throw ArgumentError.value(maximumEvents, 'maximumEvents');
  }
  final abortHandle = ContentMediaIoAbortHandle();
  if (cancelSignal != null) {
    unawaited(cancelSignal.then((_) => abortHandle.cancel()));
  }
  return _readContentMediaStreamBounded(
    stream,
    maxBytes: maxBytes,
    maximumEvents: maximumEvents,
    totalTimeout: totalTimeout,
    idleTimeout: idleTimeout,
    abortHandle: abortHandle,
    emptyMessage: 'Selected file is empty.',
    oversizedMessage: 'Selected file is too large.',
    timeoutMessage: 'Selected file read timed out.',
    cleanupTimeout: cleanupTimeout,
    onOwnedChunkForTesting: onOwnedChunk,
  );
}

Future<Uint8List> _readContentMediaStreamBounded(
  Stream<List<int>> stream, {
  required int maxBytes,
  required int maximumEvents,
  required Duration totalTimeout,
  required Duration idleTimeout,
  required ContentMediaIoAbortHandle abortHandle,
  required String emptyMessage,
  required String oversizedMessage,
  required String timeoutMessage,
  Duration cleanupTimeout = contentMediaProviderCleanupTimeout,
  void Function(Uint8List)? onOwnedChunkForTesting,
}) {
  return _BoundedContentMediaStreamReader(
    stream: stream,
    maxBytes: maxBytes,
    maximumEvents: maximumEvents,
    totalTimeout: totalTimeout,
    idleTimeout: idleTimeout,
    abortHandle: abortHandle,
    emptyMessage: emptyMessage,
    oversizedMessage: oversizedMessage,
    timeoutMessage: timeoutMessage,
    cleanupTimeout: cleanupTimeout,
    onOwnedChunkForTesting: onOwnedChunkForTesting,
  ).read();
}

final class _BoundedContentMediaStreamReader {
  _BoundedContentMediaStreamReader({
    required this.stream,
    required this.maxBytes,
    required this.maximumEvents,
    required this.totalTimeout,
    required this.idleTimeout,
    required this.abortHandle,
    required this.emptyMessage,
    required this.oversizedMessage,
    required this.timeoutMessage,
    required this.cleanupTimeout,
    required this.onOwnedChunkForTesting,
  });

  final Stream<List<int>> stream;
  final int maxBytes;
  final int maximumEvents;
  final Duration totalTimeout;
  final Duration idleTimeout;
  final ContentMediaIoAbortHandle abortHandle;
  final String emptyMessage;
  final String oversizedMessage;
  final String timeoutMessage;
  final Duration cleanupTimeout;
  final void Function(Uint8List)? onOwnedChunkForTesting;

  final List<Uint8List> _ownedChunks = <Uint8List>[];
  final Completer<Uint8List> _completer = Completer<Uint8List>();
  StreamSubscription<List<int>>? _subscription;
  Future<void>? _cancellationCleanup;
  Timer? _idleTimer;
  Timer? _totalTimer;
  void Function() _detachAbort = () {};
  int _total = 0;
  int _eventCount = 0;

  Future<Uint8List> read() async {
    _validateStreamParameters(
      maxBytes: maxBytes,
      maximumEvents: maximumEvents,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      cleanupTimeout: cleanupTimeout,
    );
    abortHandle.ensureActive();
    _totalTimer = Timer(
      totalTimeout,
      () => _fail(ToolboxContentMediaException(timeoutMessage)),
    );
    try {
      _listen();
      _detachAbort = abortHandle.add(
        () => _fail(const ToolboxSecurityWorkCancelledException()),
      );
      _armIdleTimer();
      return await _completer.future;
    } finally {
      _detachAbort();
      _totalTimer?.cancel();
      _idleTimer?.cancel();
      _wipeOwnedChunks();
      await _cancelSubscriptionBounded();
    }
  }

  void _listen() {
    _subscription = stream.listen(
      _onData,
      onError: (Object error, StackTrace stackTrace) =>
          _fail(error, stackTrace),
      onDone: _onDone,
      cancelOnError: false,
    );
  }

  void _onData(List<int> chunk) {
    if (_completer.isCompleted) {
      wipeSensitiveListBestEffort(chunk);
      return;
    }
    try {
      abortHandle.ensureActive();
      _armIdleTimer();
      _eventCount += 1;
      if (_eventCount > maximumEvents || chunk.length > maxBytes - _total) {
        _fail(ToolboxContentMediaException(oversizedMessage));
        return;
      }
      if (chunk.isNotEmpty) {
        final owned = Uint8List.fromList(chunk);
        _ownedChunks.add(owned);
        _total += owned.length;
        onOwnedChunkForTesting?.call(owned);
      }
    } on Object catch (error, stackTrace) {
      _fail(error, stackTrace);
    } finally {
      wipeSensitiveListBestEffort(chunk);
    }
  }

  void _onDone() {
    _completeContentMediaStream(
      completer: _completer,
      ownedChunks: _ownedChunks,
      total: _total,
      abortHandle: abortHandle,
      emptyMessage: emptyMessage,
      fail: _fail,
    );
  }

  void _fail(Object error, [StackTrace? stackTrace]) {
    if (_completer.isCompleted) {
      return;
    }
    stackTrace == null
        ? _completer.completeError(error)
        : _completer.completeError(error, stackTrace);
  }

  void _armIdleTimer() {
    _idleTimer?.cancel();
    _idleTimer = Timer(
      idleTimeout,
      () => _fail(ToolboxContentMediaException(timeoutMessage)),
    );
  }

  void _wipeOwnedChunks() {
    for (final chunk in _ownedChunks) {
      wipeSensitiveBytes(chunk);
    }
    _ownedChunks.clear();
    _total = 0;
  }

  Future<void> _cancelSubscriptionBounded() {
    final active = _subscription;
    if (active == null) {
      return Future<void>.value();
    }
    return _cancellationCleanup ??= () async {
      try {
        await active.cancel().timeout(cleanupTimeout);
      } on Object {
        // Provider cleanup is best-effort and deliberately bounded.
      }
    }();
  }
}

void _validateStreamParameters({
  required int maxBytes,
  required int maximumEvents,
  required Duration totalTimeout,
  required Duration idleTimeout,
  required Duration cleanupTimeout,
}) {
  if (maxBytes <= 0 ||
      maxBytes > ToolboxContentMediaCodecService.maxEncodedMediaBytes ||
      maximumEvents <= 0 ||
      totalTimeout <= Duration.zero ||
      idleTimeout <= Duration.zero ||
      cleanupTimeout <= Duration.zero ||
      idleTimeout > totalTimeout) {
    throw ArgumentError('Invalid bounded Content Media stream parameters.');
  }
}

void _completeContentMediaStream({
  required Completer<Uint8List> completer,
  required List<Uint8List> ownedChunks,
  required int total,
  required ContentMediaIoAbortHandle abortHandle,
  required String emptyMessage,
  required void Function(Object, [StackTrace?]) fail,
}) {
  if (completer.isCompleted) {
    return;
  }
  if (total <= 0) {
    fail(ToolboxContentMediaException(emptyMessage));
    return;
  }
  Uint8List? output;
  try {
    abortHandle.ensureActive();
    output = Uint8List(total);
    var offset = 0;
    for (final chunk in ownedChunks) {
      output.setRange(offset, offset + chunk.length, chunk);
      offset += chunk.length;
    }
    completer.complete(output);
    output = null;
  } on Object catch (error, stackTrace) {
    wipeSensitiveBytes(output);
    fail(error, stackTrace);
  }
}

final class ContentMediaPlatformReadResult {
  const ContentMediaPlatformReadResult({
    required this.name,
    required this.bytes,
    required this.path,
    required this.extension,
  });

  final String name;
  final Uint8List bytes;
  final String? path;
  final String? extension;
}

final class ContentMediaPickerMaterialization {
  const ContentMediaPickerMaterialization({
    required this.result,
    required this.operationEpoch,
  });

  final ContentMediaPlatformReadResult result;
  final int operationEpoch;

  void dispose() => wipeSensitiveBytes(result.bytes);
}

Future<({String name, Uint8List bytes, String? path, String? extension})>
readContentMediaPlatformFileForTesting(
  PlatformFile file, {
  required int maxBytes,
  bool webRuntime = true,
}) async {
  final result = await readContentMediaPlatformFile(
    file,
    maxBytes: maxBytes,
    abortHandle: ContentMediaIoAbortHandle(),
    webRuntime: webRuntime,
  );
  return (
    name: result.name,
    bytes: result.bytes,
    path: result.path,
    extension: result.extension,
  );
}

Future<ContentMediaPlatformReadResult> readContentMediaPlatformFile(
  PlatformFile file, {
  required int maxBytes,
  required ContentMediaIoAbortHandle abortHandle,
  bool webRuntime = kIsWeb,
}) async {
  try {
    final name = _validatedContentMediaProviderName(file.name);
    final extension = _contentMediaExtensionFromStrictName(name);
    final readBudget = _ProviderReadBudget(
      isCancelled: () => abortHandle.isCancelled,
      whenCancelled: abortHandle.whenCancelled,
    );
    abortHandle.ensureActive();
    final providerBytes = file.bytes;
    if (providerBytes != null) {
      return _copyResidentProviderBytes(
        file: file,
        name: name,
        extension: extension,
        providerBytes: providerBytes,
        maxBytes: maxBytes,
        abortHandle: abortHandle,
      );
    }
    final rawPath = file.path;
    _validateProviderPathResource(rawPath);
    if (!webRuntime && rawPath != null && rawPath.isNotEmpty) {
      return await _readNativePlatformFile(
        file: file,
        name: name,
        extension: extension,
        rawPath: rawPath,
        maxBytes: maxBytes,
        abortHandle: abortHandle,
        readBudget: readBudget,
      );
    }
    return await _readProviderStream(
      file: file,
      name: name,
      extension: extension,
      maxBytes: maxBytes,
      abortHandle: abortHandle,
    );
  } finally {
    wipeSensitiveBytes(file.bytes);
  }
}

ContentMediaPlatformReadResult _copyResidentProviderBytes({
  required PlatformFile file,
  required String name,
  required String? extension,
  required Uint8List providerBytes,
  required int maxBytes,
  required ContentMediaIoAbortHandle abortHandle,
}) {
  _validatePickedFileSize(providerBytes.length, maxBytes);
  if (file.size > 0 && providerBytes.length != file.size) {
    throw const ToolboxCryptoException(
      'Input file changed before the operation started.',
    );
  }
  final output = Uint8List.fromList(providerBytes);
  try {
    abortHandle.ensureActive();
    return ContentMediaPlatformReadResult(
      name: name,
      bytes: output,
      path: null,
      extension: extension,
    );
  } catch (_) {
    wipeSensitiveBytes(output);
    rethrow;
  }
}

Future<ContentMediaPlatformReadResult> _readNativePlatformFile({
  required PlatformFile file,
  required String name,
  required String? extension,
  required String rawPath,
  required int maxBytes,
  required ContentMediaIoAbortHandle abortHandle,
  required _ProviderReadBudget readBudget,
}) async {
  if (rawPath != rawPath.trim() || !path.isAbsolute(rawPath)) {
    throw const ToolboxCryptoException('Selected file path is invalid.');
  }
  final absolutePath = path.normalize(File(rawPath).absolute.path);
  _validateProviderPathResource(absolutePath);
  final sourceType = await readBudget.waitFor<FileSystemEntityType>(
    FileSystemEntity.type(absolutePath, followLinks: false),
    timeoutMessage: 'Selected file metadata timed out.',
  );
  if (sourceType != FileSystemEntityType.file) {
    throw const ToolboxCryptoException('Selected file cannot be read.');
  }
  final source = File(absolutePath);
  final diskLength = await readBudget.waitFor<int>(
    source.length(),
    timeoutMessage: 'Selected file metadata timed out.',
  );
  abortHandle.ensureActive();
  _validatePickedFileSize(diskLength, maxBytes);
  if (file.size > 0 && diskLength != file.size) {
    throw const ToolboxCryptoException(
      'Input file changed before the operation started.',
    );
  }
  final output = await _readContentMediaStreamBounded(
    source.openRead(),
    maxBytes: maxBytes,
    maximumEvents: _maximumIngressEvents,
    totalTimeout: const Duration(seconds: 90),
    idleTimeout: const Duration(seconds: 15),
    abortHandle: abortHandle,
    emptyMessage: 'Selected file is empty.',
    oversizedMessage: 'Selected file is too large.',
    timeoutMessage: 'Selected file read timed out.',
  );
  return ContentMediaPlatformReadResult(
    name: name,
    bytes: output,
    path: absolutePath,
    extension: extension,
  );
}

Future<ContentMediaPlatformReadResult> _readProviderStream({
  required PlatformFile file,
  required String name,
  required String? extension,
  required int maxBytes,
  required ContentMediaIoAbortHandle abortHandle,
}) async {
  final readStream = file.readStream;
  if (readStream == null) {
    throw const ToolboxCryptoException('Selected file cannot be read.');
  }
  if (file.size > maxBytes) {
    _validatePickedFileSize(file.size, maxBytes);
  }
  final output = await _readContentMediaStreamBounded(
    readStream,
    maxBytes: maxBytes,
    maximumEvents: _maximumIngressEvents,
    totalTimeout: const Duration(seconds: 90),
    idleTimeout: const Duration(seconds: 15),
    abortHandle: abortHandle,
    emptyMessage: 'Selected file is empty.',
    oversizedMessage: 'Selected file is too large.',
    timeoutMessage: 'Selected file read timed out.',
  );
  if (file.size > 0 && output.length != file.size) {
    wipeSensitiveBytes(output);
    throw const ToolboxCryptoException(
      'Input file changed before the operation started.',
    );
  }
  return ContentMediaPlatformReadResult(
    name: name,
    bytes: output,
    path: null,
    extension: extension,
  );
}

String _validatedContentMediaProviderName(String name) {
  ToolboxCryptoService.validateKeyFileNameResource(
    name,
    maximumCodeUnits: ToolboxCryptoService.maxKeyFileNameCodeUnits,
    maximumUtf8Bytes: ToolboxCryptoService.maxKeyFileNameUtf8Bytes,
  );
  if (path.basename(name) != name) {
    throw const ToolboxCryptoException('Selected file name is invalid.');
  }
  return name;
}

String? _contentMediaExtensionFromStrictName(String name) {
  final extension = path.extension(name);
  return extension.isEmpty ? null : extension.substring(1).toLowerCase();
}

void _validateProviderPathResource(String? value) {
  if (value == null) {
    return;
  }
  if (value.length > _maximumProviderPathCodeUnits) {
    throw const ToolboxCryptoException(
      'Selected file provider path is too large.',
    );
  }
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit <= 0x1f ||
        (codeUnit >= 0x7f && codeUnit <= 0x9f) ||
        (codeUnit >= 0x202a && codeUnit <= 0x202e) ||
        (codeUnit >= 0x2066 && codeUnit <= 0x2069)) {
      throw const ToolboxCryptoException(
        'Selected file provider path is invalid.',
      );
    }
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      if (index + 1 >= value.length) {
        throw const ToolboxCryptoException(
          'Selected file provider path is invalid.',
        );
      }
      final next = value.codeUnitAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw const ToolboxCryptoException(
          'Selected file provider path is invalid.',
        );
      }
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw const ToolboxCryptoException(
        'Selected file provider path is invalid.',
      );
    }
  }
}

void _validatePickedFileSize(int size, int maxBytes) {
  if (size <= 0) {
    throw const ToolboxCryptoException('Selected file is empty.');
  }
  if (size > maxBytes) {
    throw ToolboxCryptoException(
      'Selected file is too large. Limit: ${_formatBytes(maxBytes)}.',
    );
  }
}

String _formatBytes(int bytes) {
  if (bytes < 1024) {
    return '$bytes B';
  }
  const units = <String>['KB', 'MB', 'GB'];
  var value = bytes / 1024.0;
  var unit = units.first;
  for (var index = 1; index < units.length && value >= 1024; index += 1) {
    value /= 1024.0;
    unit = units[index];
  }
  return '${value.toStringAsFixed(value >= 10 ? 1 : 2)} $unit';
}

final class _ProviderReadBudget {
  _ProviderReadBudget({this.isCancelled, this.whenCancelled})
    : _clock = Stopwatch()..start();

  static const Duration _idleTimeout = Duration(seconds: 5);
  static const Duration _totalTimeout = Duration(seconds: 60);

  final bool Function()? isCancelled;
  final Future<void>? whenCancelled;
  final Stopwatch _clock;

  void _throwIfCancelled() {
    if (isCancelled?.call() == true) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  Future<T> waitFor<T>(
    Future<T> operation, {
    required String timeoutMessage,
  }) async {
    _throwIfCancelled();
    final remaining = _totalTimeout - _clock.elapsed;
    if (remaining <= Duration.zero) {
      throw const ToolboxCryptoException(
        'Selected file provider exceeded the read deadline.',
      );
    }
    final wait = remaining < _idleTimeout ? remaining : _idleTimeout;
    final timeout = Completer<_ProviderWaitOutcome<T>>();
    final timer = Timer(
      wait,
      () => timeout.complete(_ProviderWaitTimeout<T>()),
    );
    late final _ProviderWaitOutcome<T> outcome;
    try {
      outcome = await Future.any(<Future<_ProviderWaitOutcome<T>>>[
        operation.then<_ProviderWaitOutcome<T>>(
          _ProviderWaitValue<T>.new,
          onError: (Object error, StackTrace stackTrace) =>
              _ProviderWaitError<T>(error, stackTrace),
        ),
        if (whenCancelled case final cancellation?)
          cancellation.then<_ProviderWaitOutcome<T>>(
            (_) => _ProviderWaitCancelled<T>(),
          ),
        timeout.future,
      ]);
    } finally {
      timer.cancel();
    }
    _throwIfCancelled();
    return switch (outcome) {
      _ProviderWaitValue<T>(:final value) => value,
      _ProviderWaitError<T>(:final error, :final stackTrace) =>
        Error.throwWithStackTrace(error, stackTrace),
      _ProviderWaitCancelled<T>() =>
        throw const ToolboxSecurityWorkCancelledException(),
      _ProviderWaitTimeout<T>() => throw ToolboxCryptoException(timeoutMessage),
    };
  }
}

sealed class _ProviderWaitOutcome<T> {
  const _ProviderWaitOutcome();
}

final class _ProviderWaitValue<T> extends _ProviderWaitOutcome<T> {
  const _ProviderWaitValue(this.value);
  final T value;
}

final class _ProviderWaitError<T> extends _ProviderWaitOutcome<T> {
  const _ProviderWaitError(this.error, this.stackTrace);
  final Object error;
  final StackTrace stackTrace;
}

final class _ProviderWaitCancelled<T> extends _ProviderWaitOutcome<T> {}

final class _ProviderWaitTimeout<T> extends _ProviderWaitOutcome<T> {}
