import 'dart:async';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

import '../../../core/crypto/crypto_types.dart';
import '../application/file_crypto_stream_contracts.dart';

export '../application/file_crypto_stream_contracts.dart';

abstract final class StreamLimits {
  static const int eventBytes = 4 * 1024 * 1024;
  static const int events = 1024 * 1024;
  static const int emptyEvents = 1024;
}

Uint8List copyAndValidateStreamEvent(
  List<int> event, {
  required String accessFailureMessage,
}) {
  Never throwAccessFailure() =>
      throw ToolboxCryptoException(accessFailureMessage);

  late final int eventLength;
  try {
    eventLength = event.length;
  } on Object {
    // The exception type is producer-controlled too. Even a deliberately
    // thrown ToolboxCryptoException must not cross this trust boundary.
    throwAccessFailure();
  }
  if (eventLength < 0) {
    throwAccessFailure();
  }
  if (eventLength > StreamLimits.eventBytes) {
    throw const ToolboxCryptoException('Crypto stream chunk is too large.');
  }

  Uint8List? owned;
  try {
    owned = Uint8List(eventLength);
    if (event is Uint8List) {
      try {
        owned.setRange(0, eventLength, event);
      } on Object {
        wipeOwnedStreamEvent(owned);
        throwAccessFailure();
      }
      return owned;
    }
    for (var index = 0; index < eventLength; index += 1) {
      late final int value;
      try {
        value = event[index];
      } on Object {
        wipeOwnedStreamEvent(owned);
        throwAccessFailure();
      }
      if (value < 0 || value > 255) {
        wipeOwnedStreamEvent(owned);
        throw const ToolboxCryptoException('Crypto envelope is invalid.');
      }
      owned[index] = value;
    }
    return owned;
  } on Object {
    wipeOwnedStreamEvent(owned);
    rethrow;
  }
}

final class UntrustedFileStreamFailure implements Exception {
  const UntrustedFileStreamFailure();
}

void wipeOwnedStreamEvent(Uint8List? bytes) {
  if (bytes != null) {
    wipeSensitiveListBestEffort(bytes);
  }
}

class WipeableChunkAccumulator {
  final List<Uint8List> _chunks = <Uint8List>[];
  int _length = 0;

  void add(Uint8List bytes) {
    final owned = Uint8List.fromList(bytes);
    _chunks.add(owned);
    _length += owned.length;
  }

  Uint8List takeBytes() {
    final output = Uint8List(_length);
    var offset = 0;
    try {
      for (final chunk in _chunks) {
        output.setRange(offset, offset + chunk.length, chunk);
        offset += chunk.length;
      }
      return output;
    } catch (_) {
      wipeSensitiveListBestEffort(output);
      rethrow;
    } finally {
      wipe();
    }
  }

  void wipe() {
    for (final chunk in _chunks) {
      wipeSensitiveListBestEffort(chunk);
    }
    _chunks.clear();
    _length = 0;
  }
}

class FileStreamReader {
  FileStreamReader(
    Stream<List<int>> stream, {
    required this.declaredLength,
    required this._budget,
    required this.inputWaitsAreCancelable,
  }) : _iterator = StreamIterator<List<int>>(stream);

  final int declaredLength;
  final StreamIterator<List<int>> _iterator;
  final ToolboxCryptoOperationBudget _budget;
  final bool inputWaitsAreCancelable;
  Uint8List? _active;
  int _activeOffset = 0;
  int _consumed = 0;
  int _eventsRead = 0;
  bool _done = false;

  Future<Uint8List> readExact(int length) async {
    if (_done || length < 0 || _consumed + length > declaredLength) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final output = Uint8List(length);
    try {
      var outputOffset = 0;
      while (outputOffset < length) {
        if (_active == null || _activeOffset >= _active!.length) {
          if (!await _moveNextNonEmpty()) {
            throw const ToolboxCryptoException('Crypto envelope is invalid.');
          }
        }
        final active = _active!;
        final copyLength = math.min(
          length - outputOffset,
          active.length - _activeOffset,
        );
        output.setRange(
          outputOffset,
          outputOffset + copyLength,
          active,
          _activeOffset,
        );
        outputOffset += copyLength;
        _activeOffset += copyLength;
        _consumed += copyLength;
      }
      return output;
    } catch (_) {
      wipeSensitiveListBestEffort(output);
      rethrow;
    }
  }

  Future<void> ensureDone() async {
    if (_consumed != declaredLength ||
        (_active != null && _activeOffset < _active!.length)) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    var consecutiveEmptyEvents = 0;
    while (await _moveNext()) {
      final event = copyAndValidateStreamEvent(
        _iterator.current,
        accessFailureMessage: 'Crypto envelope is invalid.',
      );
      try {
        if (event.isNotEmpty) {
          throw const ToolboxCryptoException('Crypto envelope is invalid.');
        }
        consecutiveEmptyEvents += 1;
        if (consecutiveEmptyEvents > StreamLimits.emptyEvents) {
          throw const ToolboxCryptoException(
            'Crypto stream contains too many empty chunks.',
          );
        }
      } finally {
        wipeOwnedStreamEvent(event);
      }
    }
    _done = true;
  }

  Future<void> cancel() async {
    try {
      if (!_done) {
        await _budget.waitForCancellation(_iterator.cancel);
      }
    } finally {
      _done = true;
      _wipeActive();
    }
  }

  Future<bool> _moveNextNonEmpty() async {
    _wipeActive();
    var consecutiveEmptyEvents = 0;
    while (await _moveNext()) {
      Uint8List? ownedEvent;
      try {
        final event = copyAndValidateStreamEvent(
          _iterator.current,
          accessFailureMessage: 'Crypto envelope is invalid.',
        );
        ownedEvent = event;
        if (event.isEmpty) {
          consecutiveEmptyEvents += 1;
          if (consecutiveEmptyEvents > StreamLimits.emptyEvents) {
            throw const ToolboxCryptoException(
              'Crypto stream contains too many empty chunks.',
            );
          }
          continue;
        }
        // Transfer ownership to the bounded reader. The next event, cancel,
        // and all parser exits wipe this buffer through _wipeActive().
        _active = event;
        ownedEvent = null;
        _activeOffset = 0;
        return true;
      } finally {
        wipeOwnedStreamEvent(ownedEvent);
      }
    }
    return false;
  }

  Future<bool> _moveNext() async {
    Future<bool> moveNextUntrusted() async {
      try {
        return await _iterator.moveNext();
      } on Object {
        throw const UntrustedFileStreamFailure();
      }
    }

    try {
      final moved = inputWaitsAreCancelable
          ? await _budget.waitForCancelable(moveNextUntrusted)
          : await _budget.complete(moveNextUntrusted);
      if (!inputWaitsAreCancelable) {
        _budget.checkpoint();
      }
      if (moved) {
        _eventsRead += 1;
        if (_eventsRead > StreamLimits.events) {
          throw const ToolboxCryptoException(
            'Crypto stream contains too many chunks.',
          );
        }
      }
      return moved;
    } on UntrustedFileStreamFailure {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    } on ToolboxCryptoException {
      rethrow;
    } on Object {
      // A hostile provider must not replace a stable format/transport failure
      // with an arbitrary exception that may contain paths or platform data.
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
  }

  void _wipeActive() {
    final active = _active;
    if (active != null) {
      wipeSensitiveListBestEffort(active);
    }
    _active = null;
    _activeOffset = 0;
  }
}
