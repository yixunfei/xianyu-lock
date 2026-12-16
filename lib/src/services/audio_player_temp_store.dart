import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:path_provider/path_provider.dart';

import 'audio_player_temp_store/audio_player_temp_naming.dart';
import 'audio_player_temp_store/audio_player_temp_store_runtime.dart';

typedef AudioPlayerTemporaryDirectoryProvider = Future<Directory> Function();

/// A process-scoped lease for an audio preview file.
///
/// The path is deliberately random and never contains a content fingerprint.
/// Call [release] only after the native player has stopped using the source.
class AudioPlayerTempLease {
  AudioPlayerTempLease._(this.path, this._releaseCallback);

  final String path;
  final Future<void> Function() _releaseCallback;
  bool _released = false;

  Future<void> release() async {
    if (_released) {
      return;
    }
    _released = true;
    await _releaseCallback();
  }
}

/// Stores desktop byte-playback fallbacks in an isolated random session.
///
/// SHA-256 is used only as an in-memory de-duplication key. Neither the digest
/// nor the caller's source path is written to disk. A locked lease file lets a
/// later process remove abandoned sessions without deleting a live session
/// belonging to another app process.
///
/// Dart does not expose an `openat`/`openat2` equivalent with `O_NOFOLLOW`, nor
/// an opened-handle inode identity. The implementation therefore fails closed
/// for detectable link and length swaps, but cannot eliminate empty-hardlink,
/// inode, parent-directory, equal-length replacement, or final rename races.
class AudioPlayerTempStore {
  AudioPlayerTempStore({
    AudioPlayerTemporaryDirectoryProvider? temporaryDirectoryProvider,
    Random? secureRandom,
    this.maxBytes = 128 * 1024 * 1024,
    this.maxEntries = 16,
    this.startupGracePeriod = const Duration(minutes: 1),
    this.beforeSessionLeaseOpenForTesting,
    this.beforePartialOpenForTesting,
  }) {
    _runtime = AudioPlayerTempStoreRuntime<AudioPlayerTempLease>(
      (path, release) => AudioPlayerTempLease._(path, release),
      temporaryDirectoryProvider:
          temporaryDirectoryProvider ?? getTemporaryDirectory,
      secureRandom: secureRandom,
      maxBytes: maxBytes,
      maxEntries: maxEntries,
      startupGracePeriod: startupGracePeriod,
      beforeSessionLeaseOpenForTesting: beforeSessionLeaseOpenForTesting,
      beforePartialOpenForTesting: beforePartialOpenForTesting,
    );
  }

  static const String rootDirectoryName = audioPlayerTempRootDirectoryName;

  final int maxBytes;
  final int maxEntries;
  final Duration startupGracePeriod;
  final FutureOr<void> Function(File leaseFile)?
  beforeSessionLeaseOpenForTesting;
  final FutureOr<void> Function(File partialFile)? beforePartialOpenForTesting;

  late final AudioPlayerTempStoreRuntime<AudioPlayerTempLease> _runtime;

  Future<void> prepare() => _runtime.prepare();

  Future<AudioPlayerTempLease> acquire(
    Uint8List bytes, {
    String? mimeType,
    String? hintPath,
  }) async {
    return await _runtime.acquire(
      bytes,
      mimeType: mimeType,
      hintPath: hintPath,
    );
  }

  Future<void> retryPendingDeletes() async {
    await _runtime.retryPendingDeletes();
  }

  /// Releases every preview file and removes this process session when
  /// possible. Deletion remains best-effort because native decoders may still
  /// hold an operating-system file handle and flash/CoW storage cannot provide
  /// a physical-erasure guarantee.
  Future<void> close() => _runtime.close();
}
