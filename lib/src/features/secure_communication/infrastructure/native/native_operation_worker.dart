import 'dart:async';
import 'dart:isolate';

/// One bounded in-flight operation on a reusable native worker. Closing queues
/// an orderly exit after native work settles; it never kills an FFI call.
final class NativeOperationWorker<Q, R> {
  NativeOperationWorker(this._invoke);

  final R Function(Q) _invoke;
  Future<SendPort>? _starting;
  ReceivePort? _responses;
  Completer<R>? _pending;
  bool _closed = false;

  Future<R> run(Q request) {
    if (_closed || _pending != null) {
      return Future.error(StateError('Native worker is closed or busy.'));
    }
    final pending = Completer<R>();
    _pending = pending;
    unawaited(_send(request, pending));
    return pending.future.whenComplete(() {
      _pending = null;
    });
  }

  Future<void> _send(Q request, Completer<R> pending) async {
    try {
      final port = await (_starting ??= _start());
      if (_closed) throw StateError('Native worker is closed.');
      port.send(request);
    } catch (error, stack) {
      if (!pending.isCompleted) pending.completeError(error, stack);
    }
  }

  Future<SendPort> _start() async {
    final ready = Completer<SendPort>();
    final responses = ReceivePort();
    _responses = responses;
    responses.listen((Object? message) {
      if (message is SendPort) {
        ready.complete(message);
      } else if (message == null) {
        final error = StateError('Native worker exited.');
        if (!ready.isCompleted) ready.completeError(error);
        final pending = _pending;
        if (pending != null && !pending.isCompleted) {
          pending.completeError(error);
        }
        _closed = true;
        responses.close();
      } else if (message is _WorkerResult) {
        final pending = _pending;
        if (pending == null || pending.isCompleted) return;
        if (message.error != null) {
          pending.completeError(message.error!, message.stack!);
        } else {
          pending.complete(message.value as R);
        }
      }
    });
    try {
      await Isolate.spawn(
        _serve<Q, R>,
        (responses.sendPort, _invoke),
        onExit: responses.sendPort,
        errorsAreFatal: true,
      );
      return await ready.future;
    } catch (_) {
      responses.close();
      rethrow;
    }
  }

  void close() {
    if (_closed) return;
    _closed = true;
    final starting = _starting;
    if (starting == null) {
      _responses?.close();
    } else {
      unawaited(
        starting.then((port) => port.send(null), onError: (Object _) {}),
      );
    }
  }
}

final class _WorkerResult {
  const _WorkerResult(this.value, this.error, this.stack);
  final Object? value;
  final Object? error;
  final StackTrace? stack;
}

void _serve<Q, R>((SendPort, R Function(Q)) setup) {
  final requests = ReceivePort();
  setup.$1.send(requests.sendPort);
  requests.listen((Object? request) {
    if (request == null) {
      requests.close();
      return;
    }
    try {
      setup.$1.send(_WorkerResult(setup.$2(request as Q), null, null));
    } catch (error, stack) {
      setup.$1.send(_WorkerResult(null, error, stack));
    }
  });
}
