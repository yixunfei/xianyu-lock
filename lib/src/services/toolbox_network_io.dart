import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import '../core/security/sensitive_bytes.dart';
import 'toolbox_security_work_admission_controller.dart';

const int toolboxNetworkResourceMaxUrlCharacters = 4096;
const int toolboxNetworkMaxResolvedAddresses = 16;
const Duration toolboxNetworkProviderCleanupTimeout = Duration(seconds: 2);

bool toolboxNetworkHostIsLocalOrNumeric(String host) {
  var normalized = host.trim().toLowerCase();
  if (normalized.startsWith('[') && normalized.endsWith(']')) {
    normalized = normalized.substring(1, normalized.length - 1);
  }
  if (normalized.isEmpty ||
      normalized == 'localhost' ||
      normalized.endsWith('.localhost')) {
    return true;
  }
  final parsed = InternetAddress.tryParse(normalized);
  if (parsed != null) {
    return !toolboxNetworkAddressIsGloballyRoutable(parsed);
  }
  final numericLabel = RegExp(r'^(0x[0-9a-f]+|\d+)$');
  if (numericLabel.hasMatch(normalized)) {
    return true;
  }
  final parts = normalized.split('.');
  return parts.length >= 2 &&
      parts.every((part) => part.isNotEmpty && numericLabel.hasMatch(part));
}

bool toolboxNetworkAddressIsGloballyRoutable(InternetAddress address) {
  final raw = address.rawAddress;
  if (raw.length == 4) {
    return _toolboxIpv4IsGloballyRoutable(raw[0], raw[1], raw[2], raw[3]);
  }
  if (raw.length != 16 || (raw[0] & 0xe0) != 0x20) {
    return false;
  }
  if (raw[0] == 0x20 && raw[1] == 0x01 && raw[2] <= 0x01) {
    return false;
  }
  if (raw[0] == 0x20 && raw[1] == 0x01 && raw[2] == 0x0d && raw[3] == 0xb8) {
    return false;
  }
  if (raw[0] == 0x3f && raw[1] == 0xff && (raw[2] & 0xf0) == 0x00) {
    return false;
  }
  return !(raw[0] == 0x20 && raw[1] == 0x02);
}

bool toolboxNetworkAddressMatches(
  InternetAddress address,
  Iterable<InternetAddress> allowedAddresses, {
  required bool requirePublicAddress,
}) {
  if (requirePublicAddress &&
      !toolboxNetworkAddressIsGloballyRoutable(address)) {
    return false;
  }
  final actual = address.rawAddress;
  return allowedAddresses.any((allowed) {
    if (requirePublicAddress &&
        !toolboxNetworkAddressIsGloballyRoutable(allowed)) {
      return false;
    }
    final expected = allowed.rawAddress;
    if (actual.length != expected.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < actual.length; index += 1) {
      difference |= actual[index] ^ expected[index];
    }
    return difference == 0;
  });
}

Future<ConnectionTask<Socket>> toolboxCreatePinnedConnection(
  Uri uri,
  List<InternetAddress> addresses, {
  required bool requirePublicAddress,
  Future<ConnectionTask<Socket>> Function(InternetAddress, int)? connector,
}) async {
  ConnectionTask<Socket>? activeTask;
  Socket? activeSocket;
  var cancelled = false;

  Future<Socket> connect() async {
    Object? lastError;
    StackTrace? lastStackTrace;
    for (final address in addresses) {
      if (cancelled) {
        throw const ToolboxNetworkResourceException(
          'Network connection was cancelled.',
        );
      }
      try {
        final rawTask = await (connector ?? Socket.startConnect)(
          address,
          uri.port,
        );
        activeTask = rawTask;
        // Cancellation can arrive before startConnect returns its task.
        // Still observe its socket future so late sockets/errors are owned.
        if (cancelled) rawTask.cancel();
        final rawSocket = await rawTask.socket;
        activeTask = null;
        activeSocket = rawSocket;
        if (cancelled) {
          throw const ToolboxNetworkResourceException(
            'Network connection was cancelled.',
          );
        }
        _validateToolboxRemoteAddress(
          rawSocket,
          addresses,
          requirePublicAddress: requirePublicAddress,
        );
        final secureSocket = await SecureSocket.secure(
          rawSocket,
          host: uri.host,
        );
        activeSocket = secureSocket;
        if (cancelled) {
          throw const ToolboxNetworkResourceException(
            'Network connection was cancelled.',
          );
        }
        _validateToolboxRemoteAddress(
          secureSocket,
          addresses,
          requirePublicAddress: requirePublicAddress,
        );
        activeSocket = null;
        return secureSocket;
      } on Object catch (error, stackTrace) {
        activeTask = null;
        activeSocket?.destroy();
        activeSocket = null;
        lastError = error;
        lastStackTrace = stackTrace;
      }
    }
    Error.throwWithStackTrace(
      lastError ??
          const ToolboxNetworkResourceException('Network connection failed.'),
      lastStackTrace ?? StackTrace.current,
    );
  }

  return ConnectionTask.fromSocket<Socket>(connect(), () {
    cancelled = true;
    activeTask?.cancel();
    activeSocket?.destroy();
  });
}

bool _toolboxIpv4IsGloballyRoutable(int a, int b, int c, int d) {
  return !(a == 0 ||
      a == 10 ||
      a == 127 ||
      (a == 100 && b >= 64 && b <= 127) ||
      (a == 168 && b == 63 && c == 129 && d == 16) ||
      (a == 169 && b == 254) ||
      (a == 172 && b >= 16 && b <= 31) ||
      (a == 192 && b == 0 && c == 0) ||
      (a == 192 && b == 0 && c == 2) ||
      (a == 192 && b == 31 && c == 196) ||
      (a == 192 && b == 52 && c == 193) ||
      (a == 192 && b == 88 && c == 99) ||
      (a == 192 && b == 168) ||
      (a == 192 && b == 175 && c == 48) ||
      (a == 198 && (b == 18 || b == 19)) ||
      (a == 198 && b == 51 && c == 100) ||
      (a == 203 && b == 0 && c == 113) ||
      a >= 224);
}

void _validateToolboxRemoteAddress(
  Socket socket,
  List<InternetAddress> addresses, {
  required bool requirePublicAddress,
}) {
  if (!toolboxNetworkAddressMatches(
    socket.remoteAddress,
    addresses,
    requirePublicAddress: requirePublicAddress,
  )) {
    socket.destroy();
    throw const ToolboxNetworkResourceException(
      'Network connection address changed.',
    );
  }
}

String validateToolboxNetworkUrlResource(
  String raw, {
  String invalidMessage = 'Network URL is invalid.',
  String emptyMessage = 'Network URL is empty.',
  int maxCharacters = toolboxNetworkResourceMaxUrlCharacters,
}) {
  if (maxCharacters <= 0 || raw.length > maxCharacters) {
    throw ToolboxNetworkResourceException(invalidMessage);
  }
  final normalized = raw.trim();
  if (normalized.isEmpty) {
    throw ToolboxNetworkResourceException(emptyMessage);
  }
  for (var index = 0; index < normalized.length; index += 1) {
    final codeUnit = normalized.codeUnitAt(index);
    if (codeUnit < 0x21 || codeUnit > 0x7e) {
      throw ToolboxNetworkResourceException(invalidMessage);
    }
  }
  return normalized;
}

final class ToolboxNetworkResourceException implements Exception {
  const ToolboxNetworkResourceException(this.message);

  final String message;

  @override
  String toString() => message;
}

final class ToolboxNetworkIoAbortHandle {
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

Future<void> abortToolboxNetworkResponse(
  HttpClientResponse response, {
  Duration cleanupTimeout = toolboxNetworkProviderCleanupTimeout,
}) async {
  try {
    final socket = await response.detachSocket();
    socket.destroy();
  } on Object {
    final subscription = response.listen((_) {});
    try {
      await subscription.cancel().timeout(cleanupTimeout);
    } on Object {
      // Hostile response cleanup is bounded and best-effort.
    }
  }
}

Future<Uint8List> readToolboxBoundedByteStream(
  Stream<List<int>> stream, {
  required int maxBytes,
  required int maximumAllowedBytes,
  required int maximumEvents,
  required Duration totalTimeout,
  required Duration idleTimeout,
  required ToolboxNetworkIoAbortHandle abortHandle,
  required String emptyMessage,
  required String oversizedMessage,
  required String timeoutMessage,
  Duration cleanupTimeout = toolboxNetworkProviderCleanupTimeout,
  void Function(Uint8List)? onOwnedChunkForTesting,
}) {
  return _BoundedToolboxByteStreamReader(
    stream: stream,
    maxBytes: maxBytes,
    maximumAllowedBytes: maximumAllowedBytes,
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

final class _BoundedToolboxByteStreamReader {
  _BoundedToolboxByteStreamReader({
    required this.stream,
    required this.maxBytes,
    required this.maximumAllowedBytes,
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
  final int maximumAllowedBytes;
  final int maximumEvents;
  final Duration totalTimeout;
  final Duration idleTimeout;
  final ToolboxNetworkIoAbortHandle abortHandle;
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
    _validateParameters();
    abortHandle.ensureActive();
    _totalTimer = Timer(totalTimeout, () {
      _fail(ToolboxNetworkResourceException(timeoutMessage));
    });
    try {
      _subscription = stream.listen(
        _onData,
        onError: (Object error, StackTrace stackTrace) =>
            _fail(error, stackTrace),
        onDone: _onDone,
        cancelOnError: false,
      );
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

  void _validateParameters() {
    if (maxBytes <= 0 ||
        maxBytes > maximumAllowedBytes ||
        maximumAllowedBytes <= 0 ||
        maximumEvents <= 0 ||
        totalTimeout <= Duration.zero ||
        idleTimeout <= Duration.zero ||
        cleanupTimeout <= Duration.zero ||
        idleTimeout > totalTimeout) {
      throw ArgumentError('Invalid bounded network stream parameters.');
    }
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
        _fail(ToolboxNetworkResourceException(oversizedMessage));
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
    if (_completer.isCompleted) {
      return;
    }
    if (_total <= 0) {
      _fail(ToolboxNetworkResourceException(emptyMessage));
      return;
    }
    Uint8List? output;
    try {
      abortHandle.ensureActive();
      output = Uint8List(_total);
      var offset = 0;
      for (final chunk in _ownedChunks) {
        output.setRange(offset, offset + chunk.length, chunk);
        offset += chunk.length;
      }
      _completer.complete(output);
      output = null;
    } on Object catch (error, stackTrace) {
      wipeSensitiveBytes(output);
      _fail(error, stackTrace);
    }
  }

  void _fail(Object error, [StackTrace? stackTrace]) {
    if (_completer.isCompleted) {
      return;
    }
    if (stackTrace == null) {
      _completer.completeError(error);
    } else {
      _completer.completeError(error, stackTrace);
    }
  }

  void _armIdleTimer() {
    _idleTimer?.cancel();
    _idleTimer = Timer(idleTimeout, () {
      _fail(ToolboxNetworkResourceException(timeoutMessage));
    });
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
