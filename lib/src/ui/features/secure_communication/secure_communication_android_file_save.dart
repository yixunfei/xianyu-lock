import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../../services/secure_communication_recorded_file_save.dart';
import '../../../services/secure_communication_recorded_send.dart';
import '../../../services/toolbox_picker_interaction.dart';

/// SAF selection owns no bytes. Only an adopted, revalidated interaction can
/// ask the native writer to write and reopen that exact destination.
final class SecureCommunicationAndroidFileSave
    implements SecureCommunicationFileSaveOperation {
  SecureCommunicationAndroidFileSave({
    required this.coordinator,
    required this.kind,
    this.pickerTimeout = const Duration(seconds: 60),
    this.writeTimeout = const Duration(seconds: 30),
  });

  final ToolboxPickerInteractionCoordinator coordinator;
  final String kind;
  final Duration pickerTimeout;
  final Duration writeTimeout;
  static const channel = MethodChannel(
    'app.vocabulary.cipher_vault_toolbox/communication_document',
  );
  final _id = SecureCommunicationRecordedSend.newLogicalOperationId();
  ToolboxPickerInteraction? _interaction;
  bool _used = false;
  bool _cancelled = false;
  bool _writeRequested = false;

  @override
  Future<ToolboxPickerSaveResult> save(
    Uint8List bytes, {
    required bool Function() isCurrent,
    Future<void> Function()? revalidate,
  }) async {
    if (_used || _cancelled || !isCurrent()) return _outcome(false);
    if (pickerTimeout <= Duration.zero ||
        pickerTimeout > const Duration(seconds: 60) ||
        writeTimeout <= Duration.zero ||
        writeTimeout > const Duration(seconds: 30)) {
      throw ArgumentError('Invalid document timeout');
    }
    _used = true;
    try {
      final interaction = _interaction = coordinator.begin(
        purpose: 'communication-artifact-export',
      );
      final picked = await Future.any([
        _invoke('pick', {'name': '$kind.cvtcomm'}).timeout(pickerTimeout),
        interaction.whenCancelled.then((_) => <Object?, Object?>{}),
      ]);
      if (picked['status'] == 'invalid') throw DocumentSelectionFailure.invalid;
      if (picked['status'] == 'unavailable') {
        throw DocumentSelectionFailure.unavailable;
      }
      if (picked['status'] != 'selected' ||
          !coordinator.markPickerReturned(interaction) ||
          !await coordinator.waitUntilAdoptable(interaction) ||
          !coordinator.beginProviderMaterialization(interaction)) {
        return _outcome(false);
      }
      await revalidate?.call().timeout(const Duration(seconds: 5));
      if (!isCurrent() ||
          _cancelled ||
          !coordinator.isCurrentMaterialization(interaction)) {
        return _outcome(false);
      }
      _writeRequested = true;
      final result = await Future.any([
        _invoke('save', {'bytes': bytes}).timeout(writeTimeout),
        interaction.whenCancelled.then((_) => <Object?, Object?>{}),
      ]);
      if (result['status'] == 'cancelled') return _outcome(false);
      final digest = result['digest'];
      final verified =
          result.length == 4 &&
          result['status'] == 'verified' &&
          result['length'] == bytes.length &&
          digest is Uint8List &&
          listEquals(digest, communicationFileDigest(bytes));
      if (!verified ||
          _cancelled ||
          !isCurrent() ||
          !coordinator.complete(interaction)) {
        return _outcome(true);
      }
      return ToolboxPickerSaveResult(
        outcome: ToolboxPickerSaveOutcome.committed,
        displayedName: '$kind.cvtcomm',
        platformCopyIrrevocable: true,
      );
    } on DocumentSelectionFailure {
      rethrow;
    } on TimeoutException {
      if (!_writeRequested) throw DocumentSelectionFailure.timeout;
      return _outcome(true);
    } on PlatformException catch (error) {
      if (_writeRequested) return _outcome(true);
      throw switch (error.code) {
        'busy' => DocumentSelectionFailure.busy,
        'invalid' => DocumentSelectionFailure.invalid,
        _ => DocumentSelectionFailure.unavailable,
      };
    } on StateError {
      if (_interaction == null && isCurrent() && coordinator.hostReady) {
        throw DocumentSelectionFailure.busy;
      }
      return _outcome(_writeRequested);
    } on Object {
      if (!_writeRequested) throw DocumentSelectionFailure.unavailable;
      return _outcome(true);
    } finally {
      final interaction = _interaction;
      if (interaction != null) coordinator.cancel(interaction);
      await _cancelNative();
    }
  }

  Future<Map<Object?, Object?>> _invoke(
    String method,
    Map<String, Object> args,
  ) async {
    final result = await channel.invokeMethod<Object?>(method, {
      'id': _id,
      ...args,
    });
    if (result is! Map || result['id'] != _id) {
      throw const FormatException('Unbound document response');
    }
    return result.cast<Object?, Object?>();
  }

  ToolboxPickerSaveResult _outcome(bool uncertain) => ToolboxPickerSaveResult(
    outcome: uncertain
        ? ToolboxPickerSaveOutcome.indeterminate
        : ToolboxPickerSaveOutcome.cancelledBeforeCommit,
    displayedName: null,
    platformCopyIrrevocable: uncertain,
  );

  Future<void> _cancelNative() async {
    try {
      await _invoke('cancel', {}).timeout(const Duration(milliseconds: 250));
    } on Object {
      /* The native owner remains occupied until I/O settles. */
    }
  }

  @override
  Future<void> cancel() async {
    _cancelled = true;
    final interaction = _interaction;
    if (interaction != null) coordinator.cancel(interaction);
    await _cancelNative();
  }
}
