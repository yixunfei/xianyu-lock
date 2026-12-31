import 'dart:async';

import 'package:file_picker/file_picker.dart';

import 'picker_cache_copy.dart';
import 'toolbox_picker_interaction.dart';

/// A picker whose selected [PlatformFile] is retained by the caller rather
/// than copied into a crypto-owned buffer.
///
/// This is intended for non-secret, path-backed workflows such as public file
/// uploads. The returned value is adopted only after the initiating Flutter
/// host has resumed and regained focus. A late platform result is discarded.
typedef ToolboxPlatformFilePicker = Future<PlatformFile?> Function();

typedef ToolboxPlatformFileMaterializer<T> = FutureOr<T?> Function(
  PlatformFile file,
);

typedef ToolboxPlatformFileDisposer<T> = FutureOr<void> Function(T value);

sealed class _PlatformFilePickerOutcome {
  const _PlatformFilePickerOutcome();
}

final class _PlatformFilePickerValue extends _PlatformFilePickerOutcome {
  const _PlatformFilePickerValue(this.file);

  final PlatformFile? file;
}

final class _PlatformFilePickerError extends _PlatformFilePickerOutcome {
  const _PlatformFilePickerError(this.error, this.stackTrace);

  final Object error;
  final StackTrace stackTrace;
}

final class _PlatformFilePickerCancelled extends _PlatformFilePickerOutcome {
  const _PlatformFilePickerCancelled();
}

final class _PlatformFilePickerTimedOut extends _PlatformFilePickerOutcome {
  const _PlatformFilePickerTimedOut();
}

/// Runs one path- or stream-backed platform file selection through an exact
/// picker interaction. The returned [PlatformFile] is handed to [materialize]
/// only while the same host is active and focused.
Future<T?> runPurposeBoundPlatformFilePicker<T>({
  required ToolboxPickerInteractionCoordinator interactionCoordinator,
  required String purpose,
  required ToolboxPlatformFilePicker picker,
  required ToolboxPlatformFileMaterializer<T> materialize,
  required ToolboxPlatformFileDisposer<T> disposeMaterialized,
  Duration pickerTimeout = const Duration(seconds: 60),
  Duration adoptionTimeout = const Duration(seconds: 10),
  bool reportPickerTimeout = false,
}) async {
  _validatePickerTimeouts(pickerTimeout, adoptionTimeout);
  final ToolboxPickerInteraction interaction;
  try {
    interaction = interactionCoordinator.begin(purpose: purpose);
  } on StateError {
    return null;
  }
  final pickerFuture = Future<PlatformFile?>.sync(picker);
  final outcome = await _waitForOutcome(
    pickerFuture: pickerFuture,
    interaction: interaction,
    timeout: pickerTimeout,
  );
  if (outcome is _PlatformFilePickerCancelled) {
    _discardLateResult(pickerFuture);
    return null;
  }
  if (outcome is _PlatformFilePickerTimedOut) {
    interactionCoordinator.cancel(
      interaction,
      reason: ToolboxPickerCancellationReason.pickerTimedOut,
    );
    _discardLateResult(pickerFuture);
    if (reportPickerTimeout) {
      throw TimeoutException(
        'The platform file picker did not return.',
        pickerTimeout,
      );
    }
    return null;
  }

  final selected = outcome is _PlatformFilePickerValue ? outcome.file : null;
  if (!interactionCoordinator.markPickerReturned(interaction)) {
    if (selected != null) await _discardPlatformFile(selected);
    return null;
  }
  final adoptable = await interactionCoordinator.waitUntilAdoptable(
    interaction,
    timeout: adoptionTimeout,
  );
  if (!adoptable ||
      !interactionCoordinator.beginProviderMaterialization(interaction)) {
    if (selected != null) await _discardPlatformFile(selected);
    return null;
  }

  if (outcome is _PlatformFilePickerError) {
    interactionCoordinator.cancel(interaction);
    Error.throwWithStackTrace(outcome.error, outcome.stackTrace);
  }
  if (selected == null) {
    interactionCoordinator.complete(interaction);
    return null;
  }
  T? materialized;
  try {
    try {
      materialized = await Future<T?>.sync(() => materialize(selected));
    } finally {
      final copy = takePickerCacheCopy(selected);
      if (copy != null) await copy.dispose();
    }
    if (!interactionCoordinator.complete(interaction)) {
      final stale = materialized;
      materialized = null;
      if (stale != null) {
        await disposeMaterialized(stale);
      }
      _wipePlatformFileBytes(selected);
      return null;
    }
    return materialized;
  } catch (error, stackTrace) {
    final stale = materialized;
    materialized = null;
    if (stale != null) {
      await disposeMaterialized(stale);
    }
    final cancelled =
        interaction.isCancelled ||
        !interactionCoordinator.isCurrentMaterialization(interaction);
    interactionCoordinator.cancel(interaction);
    _wipePlatformFileBytes(selected);
    if (cancelled) {
      return null;
    }
    Error.throwWithStackTrace(error, stackTrace);
  }
}

void _validatePickerTimeouts(Duration pickerTimeout, Duration adoptionTimeout) {
  if (pickerTimeout <= Duration.zero ||
      pickerTimeout > const Duration(minutes: 5)) {
    throw ArgumentError.value(pickerTimeout, 'pickerTimeout');
  }
  if (adoptionTimeout <= Duration.zero ||
      adoptionTimeout > const Duration(minutes: 1)) {
    throw ArgumentError.value(adoptionTimeout, 'adoptionTimeout');
  }
}

Future<_PlatformFilePickerOutcome> _waitForOutcome({
  required Future<PlatformFile?> pickerFuture,
  required ToolboxPickerInteraction interaction,
  required Duration timeout,
}) async {
  final timeoutCompleter = Completer<_PlatformFilePickerOutcome>();
  final timer = Timer(
    timeout,
    () => timeoutCompleter.complete(const _PlatformFilePickerTimedOut()),
  );
  try {
    return await Future.any(<Future<_PlatformFilePickerOutcome>>[
      pickerFuture.then<_PlatformFilePickerOutcome>(
        _PlatformFilePickerValue.new,
        onError: (Object error, StackTrace stackTrace) =>
            _PlatformFilePickerError(error, stackTrace),
      ),
      interaction.whenCancelled.then<_PlatformFilePickerOutcome>(
        (_) => const _PlatformFilePickerCancelled(),
      ),
      timeoutCompleter.future,
    ]);
  } finally {
    timer.cancel();
  }
}

void _discardLateResult(Future<PlatformFile?> pickerFuture) {
  unawaited(
    pickerFuture.then<void>((file) async {
      if (file != null) {
        await _discardPlatformFile(file);
      }
    }, onError: (Object _, StackTrace _) {}),
  );
}

Future<void> _discardPlatformFile(PlatformFile file) async {
  _wipePlatformFileBytes(file);
  await takePickerCacheCopy(file)?.dispose();
}

void _wipePlatformFileBytes(PlatformFile file) {
  final bytes = file.bytes;
  if (bytes == null) {
    return;
  }
  for (var index = 0; index < bytes.length; index += 1) {
    bytes[index] = 0;
  }
}
