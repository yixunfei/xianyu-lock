import 'dart:async';

import '../domain/steganography_carrier_models.dart';
import '../domain/steganography_media_session_models.dart';
import 'steganography_carrier_ports.dart';

/// Read-only cooperative cancellation capability shared with one backend.
abstract interface class SteganographyMediaCancellationToken {
  bool get isCancellationRequested;

  void throwIfCancellationRequested();

  /// Registers a synchronous notification and returns an idempotent detach
  /// callback. A listener added after cancellation is invoked immediately.
  void Function() addListener(void Function() listener);
}

/// Owns cancellation authority while exposing only [token] to a backend.
final class SteganographyMediaCancellationController {
  SteganographyMediaCancellationController()
    : _token = _SteganographyMediaCancellationToken();

  final _SteganographyMediaCancellationToken _token;

  SteganographyMediaCancellationToken get token => _token;

  /// Returns true only for the transition that requested cancellation.
  bool cancel() => _token._cancel();
}

final class _SteganographyMediaCancellationToken
    implements SteganographyMediaCancellationToken {
  bool _cancelled = false;
  final Set<void Function()> _listeners = <void Function()>{};

  @override
  bool get isCancellationRequested => _cancelled;

  @override
  void throwIfCancellationRequested() {
    if (_cancelled) {
      throw const SteganographyMediaSessionCancelledException();
    }
  }

  @override
  void Function() addListener(void Function() listener) {
    if (_cancelled) {
      listener();
      return _noOp;
    }
    _listeners.add(listener);
    var attached = true;
    return () {
      if (attached) {
        attached = false;
        _listeners.remove(listener);
      }
    };
  }

  bool _cancel() {
    if (_cancelled) {
      return false;
    }
    _cancelled = true;
    final listeners = List<void Function()>.of(_listeners);
    _listeners.clear();
    for (final listener in listeners) {
      listener();
    }
    return true;
  }
}

void _noOp() {}

/// Write-only capability passed to a media backend. It deliberately exposes no
/// commit, rollback, destination path, or replacement authority.
final class SteganographyWritableOutput<TSink> {
  const SteganographyWritableOutput(this.sink);

  final TSink sink;
}

/// Temporary output owned by application orchestration.
///
/// Commit and rollback must be idempotent. A failed commit remains eligible
/// for rollback, and rollback must remove every uncommitted temporary artifact.
abstract interface class SteganographyOutputTransaction<TSink, TOutput> {
  SteganographyOutputTransactionState get state;

  SteganographyWritableOutput<TSink> get writable;

  Future<TOutput> commit();

  Future<void> rollback();
}

/// Owns the destination path or equivalent final-output authorization.
///
/// A backend receives only the write capability returned by [begin]; it never
/// receives commit, rollback, replacement, or final-path authority.
abstract interface class SteganographyTransactionalOutputPort<TSink, TOutput> {
  Future<SteganographyOutputTransaction<TSink, TOutput>> begin(
    SteganographyOutputTransactionRequest request,
  );
}

/// One running platform or native media operation.
///
/// Cancellation and close are idempotent. The state must transition to the
/// terminal result before [completion] completes. Close releases decoder,
/// encoder and file handles but never commits or deletes the output sink.
/// A backend also remains responsible for sensitive completion material that
/// it produced but that orchestration never received before cancellation.
abstract interface class SteganographyMediaOperationSession<TResult> {
  SteganographyMediaSessionState get state;

  Stream<SteganographyMediaProgress> get progress;

  Future<TResult> get completion;

  Future<void> cancel();

  Future<void> close();
}

/// Streaming capacity scan for codecs that must decode media to determine
/// usable signal positions. It has the same progress, cancellation, deadline,
/// and cleanup lifecycle as mutating media operations, but creates no output.
abstract interface class SteganographyMediaSessionCapacityEstimator<TSource>
    implements SteganographyCarrierCodecPort {
  Future<
    SteganographyMediaOperationSession<SteganographyCarrierCapacityEstimate>
  >
  openCapacity(
    SteganographyCarrierCapacityRequest<TSource> request, {
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
  });
}

abstract interface class SteganographyMediaSessionEmbedder<TSource, TSink>
    implements SteganographyCarrierCodecPort {
  Future<SteganographyMediaOperationSession<SteganographyMediaWriteReport>>
  openEmbed(
    SteganographyCarrierEmbedRequest<TSource> request, {
    required SteganographyWritableOutput<TSink> output,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
  });
}

abstract interface class SteganographyMediaSessionRevealer<TSource>
    implements SteganographyCarrierCodecPort {
  Future<SteganographyMediaOperationSession<SteganographyCarrierRevealOutcome>>
  openReveal(
    SteganographyCarrierRevealRequest<TSource> request, {
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
  });
}

abstract interface class SteganographyMediaSessionSanitizer<TSource, TSink>
    implements SteganographyCarrierCodecPort {
  Future<SteganographyMediaOperationSession<SteganographyMediaWriteReport>>
  openSanitize(
    SteganographyCarrierSanitizeRequest<TSource> request, {
    required SteganographyWritableOutput<TSink> output,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
  });
}
