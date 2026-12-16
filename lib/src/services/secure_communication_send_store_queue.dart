import 'dart:async';
import 'dart:io';

import 'package:path/path.dart' as path;

/// A timeout releases the caller, while actual I/O retains queue ownership.
abstract final class SecureCommunicationSendStoreQueue {
  static const budget = Duration(seconds: 5);
  static final Map<String, Future<void>> _queues = {};

  static Future<T> run<T>(String location, Future<T> Function() action) {
    final normalized = path.normalize(location);
    final key = Platform.isWindows ? normalized.toLowerCase() : normalized;
    final previous = _queues[key] ?? Future<void>.value();
    final pending = previous.then((_) => action());
    final settled = pending.then<void>((_) {}, onError: (Object _) {});
    _queues[key] = settled;
    unawaited(
      settled.then((_) {
        if (identical(_queues[key], settled)) _queues.remove(key);
      }),
    );
    return pending.timeout(budget);
  }
}
