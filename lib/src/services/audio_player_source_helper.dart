import 'dart:async';
import 'dart:io';

import 'package:audioplayers/audioplayers.dart';
import 'package:flutter/foundation.dart';

import 'audio_player_source/audio_player_source_coordinator.dart';
import 'audio_player_source/audio_player_source_deadline_policy.dart';
import 'audio_player_source/audio_player_source_logging.dart';

export 'audio_player_source/audio_player_source_deadline_policy.dart'
    show AudioPlayerSourceDeadlinePolicy;

/// Applies bounded source-provider and local-file fallbacks.
///
/// A Dart deadline can abandon and observe a hostile Future, but cannot
/// preempt plugin code that blocks the isolate synchronously or revoke a native
/// buffer already copied across a platform channel. Native stop/release calls
/// are therefore direct, bounded best-effort cancellation. Likewise, Dart has
/// no opened-file inode identity or `openat2(O_NOFOLLOW)` binding: bracketed
/// no-follow metadata checks reject detectable replacements but cannot exclude
/// a same-length regular-file or parent-directory swap. Wiping applies only to
/// Dart-owned buffers, not filesystem, plugin, codec, or native copies.
final class AudioPlayerSourceHelper {
  AudioPlayerSourceHelper._();

  static const int maximumInMemoryAudioBytes =
      audioPlayerMaximumInMemoryAudioBytes;
  static const AudioPlayerSourceDeadlinePolicy _productionDeadlinePolicy =
      AudioPlayerSourceDeadlinePolicy();
  static final AudioPlayerSourceCoordinator _coordinator =
      AudioPlayerSourceCoordinator(deadlinePolicy: () => _deadlinePolicy);

  @visibleForTesting
  static AudioPlayerSourceDeadlinePolicy? deadlinePolicyForTesting;

  static AudioPlayerSourceDeadlinePolicy get _deadlinePolicy {
    final policy = deadlinePolicyForTesting ?? _productionDeadlinePolicy;
    validateAudioPlayerSourceDeadlinePolicy(policy);
    return policy;
  }

  @visibleForTesting
  static Future<void> debugRunProviderStages({
    required Future<void> creationFuture,
    required Future<void> Function() providerOperation,
    required FutureOr<void> Function() cancel,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
  }) {
    return _coordinator.debugRunProviderStages(
      creationFuture: creationFuture,
      providerOperation: providerOperation,
      cancel: cancel,
      deadlinePolicy: deadlinePolicy,
    );
  }

  @visibleForTesting
  static Future<void> debugRunStrategies({
    required List<Future<void> Function()> operations,
    required List<FutureOr<void> Function()> cancellations,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
  }) {
    if (operations.isEmpty || operations.length != cancellations.length) {
      throw ArgumentError(
        'Strategy operations and cancellations must have equal non-zero length.',
      );
    }
    return _coordinator.debugRunStrategies(
      operations: operations,
      cancellations: cancellations,
      deadlinePolicy: deadlinePolicy,
    );
  }

  @visibleForTesting
  static Future<Uint8List> debugReadLocalFile(
    File file, {
    int maximumBytes = maximumInMemoryAudioBytes,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
    FutureOr<void> Function(File file)? afterInitialMetadata,
    Stream<List<int>> Function(File file, int endExclusive)? streamFactory,
    void Function(Uint8List chunk)? onOwnedChunkWiped,
    Future<void>? cancelWhen,
  }) {
    return _coordinator.debugReadLocalFile(
      file,
      maximumBytes: maximumBytes,
      deadlinePolicy: deadlinePolicy,
      afterInitialMetadata: afterInitialMetadata,
      streamFactory: streamFactory,
      onOwnedChunkWiped: onOwnedChunkWiped,
      cancelWhen: cancelWhen,
    );
  }

  static Future<void> setSource(
    AudioPlayer player,
    Source source, {
    required String tag,
    Map<String, Object?> data = const <String, Object?>{},
  }) async {
    await _coordinator.setSource(player, source, tag: tag, data: data);
  }

  /// Removes abandoned desktop preview sessions from earlier process runs.
  /// Failure is logged but does not prevent the rest of the application from
  /// starting; a later preview attempt still fails closed if storage is unsafe.
  static Future<void> prepareTempStorage() async {
    await _coordinator.prepareTempStorage();
  }

  /// Releases the random temporary source associated with [player].
  /// Call this only after stop/dispose so a native decoder no longer needs it.
  static Future<void> releaseTempSource(AudioPlayer player) async {
    await _coordinator.releaseTempSource(player);
  }

  static Future<void> play(
    AudioPlayer player,
    Source source, {
    required double volume,
    double playbackRate = 1.0,
    String tag = 'audio_player_source',
    AudioContext? ctx,
    PlayerMode? mode,
    Map<String, Object?> data = const <String, Object?>{},
  }) async {
    await _coordinator.play(
      player,
      source,
      volume: volume,
      playbackRate: playbackRate,
      tag: tag,
      context: ctx,
      mode: mode,
      data: data,
    );
  }

  static Future<Duration?> waitForDuration(
    AudioPlayer player, {
    required String tag,
    Map<String, Object?> data = const <String, Object?>{},
    Duration timeout = const Duration(seconds: 12),
    Duration pollInterval = const Duration(milliseconds: 120),
  }) async {
    return await _coordinator.waitForDuration(
      player,
      tag: tag,
      data: data,
      timeout: timeout,
      pollInterval: pollInterval,
    );
  }

  static String redactForLog(String value) =>
      redactAudioPlayerSourceForLog(value);
}
