import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_picker_interaction.dart';
import 'crypto_open_picker.dart' show validateCryptoProviderPathResource;

typedef AndroidSavedOutput = ({
  String folder,
  String sourceName,
  int size,
  int modifiedMs,
});

/// Android SAF export. The destination remains native and the initial picker
/// operation carries only the proposed name.
final class CryptoAndroidDocumentSave {
  const CryptoAndroidDocumentSave({
    this.channel = const MethodChannel(
      'app.vocabulary.cipher_vault_toolbox/file_crypto_content_uri',
    ),
    this.writeTimeout = const Duration(seconds: 30),
  });

  final MethodChannel channel;
  final Duration writeTimeout;
  static int _requestSequence = 0;

  Future<ToolboxPickerSaveResult> save({
    required ToolboxPickerInteractionCoordinator coordinator,
    required ToolboxPickerInteraction interaction,
    required String fileName,
    Uint8List? bytes,
    AndroidSavedOutput? savedOutput,
    required bool Function() isCurrent,
    required Duration pickerTimeout,
    required Duration adoptionTimeout,
  }) async {
    _requestSequence = _requestSequence % 0x3ffffffe + 1;
    final identity = <String, Object>{
      'protocolVersion': 1,
      'requestId': _requestSequence,
    };
    final cancelled = interaction.whenCancelled.then<_DocumentSaveReply?>(
      (_) => null,
    );
    try {
      if ((bytes == null) == (savedOutput == null)) {
        throw ArgumentError('Exactly one document source is required.');
      }
      final selection =
          await Future.any<_DocumentSaveReply?>([
            _send('pickSaveDestination', identity, {'name': fileName}),
            cancelled,
          ]).timeout(
            pickerTimeout,
            onTimeout: () {
              coordinator.cancel(
                interaction,
                reason: ToolboxPickerCancellationReason.pickerTimedOut,
              );
              return null;
            },
          );
      if (selection == null || !coordinator.markPickerReturned(interaction)) {
        return _cancelled;
      }
      final adoptable = await coordinator.waitUntilAdoptable(
        interaction,
        timeout: adoptionTimeout,
      );
      if (!adoptable ||
          !isCurrent() ||
          !coordinator.beginProviderMaterialization(interaction)) {
        return _cancelled;
      }
      if (selection.status == 'cancelled' && selection.name == null) {
        coordinator.complete(interaction);
        return _cancelled;
      }
      if (selection.status != 'selected' || selection.name != null) {
        throw const ToolboxCryptoException('Save destination is unavailable.');
      }

      return await _write(
        identity: identity,
        bytes: bytes,
        savedOutput: savedOutput,
        fileName: fileName,
        cancelled: cancelled,
        complete: () => isCurrent() && coordinator.complete(interaction),
      );
    } on Object {
      if (interaction.isCancelled || !isCurrent()) return _cancelled;
      rethrow;
    } finally {
      // Cleanup can outlive its caller, but it is bound to this identity.
      coordinator.cancel(interaction);
      await _cancelNative(identity);
    }
  }

  Future<ToolboxPickerSaveResult> _write({
    required Map<String, Object> identity,
    required Uint8List? bytes,
    required AndroidSavedOutput? savedOutput,
    required String fileName,
    required Future<_DocumentSaveReply?> cancelled,
    required bool Function() complete,
  }) async {
    final _DocumentSaveReply? reply;
    try {
      reply = await Future.any<_DocumentSaveReply?>([
        if (savedOutput == null)
          _send('writeSaveDestination', identity, {'bytes': bytes!})
        else
          _send('writeSavedOutput', identity, {
            'folder': savedOutput.folder,
            'sourceName': savedOutput.sourceName,
            'size': savedOutput.size,
            'modifiedMs': savedOutput.modifiedMs,
          }),
        cancelled,
      ]).timeout(writeTimeout);
    } on Object {
      // After submitting bytes, a missing reply cannot rule out a write.
      return _indeterminate;
    }
    if (reply?.status == 'failedBeforeWrite' && reply?.name == null) {
      if (!complete()) return _cancelled;
      throw const ToolboxCryptoException('Save source is unavailable.');
    }
    if (reply?.status == 'cancelled' && reply?.name == null) {
      complete();
      return _cancelled;
    }
    if (reply?.status == 'verified' && complete()) {
      return ToolboxPickerSaveResult(
        outcome: ToolboxPickerSaveOutcome.committed,
        displayedName: reply?.name ?? fileName,
        platformCopyIrrevocable: true,
      );
    }
    return _indeterminate;
  }

  static const _indeterminate = ToolboxPickerSaveResult(
    outcome: ToolboxPickerSaveOutcome.indeterminate,
    displayedName: null,
    platformCopyIrrevocable: true,
  );

  Future<_DocumentSaveReply> _send(
    String method,
    Map<String, Object> identity,
    Map<String, Object> fields,
  ) async {
    final value = await channel.invokeMethod<Object?>(method, {
      ...identity,
      ...fields,
    });
    if (value is! Map ||
        !setEquals(value.keys.toSet(), _responseKeys) ||
        value['protocolVersion'] is! int ||
        value['protocolVersion'] != identity['protocolVersion'] ||
        value['requestId'] is! int ||
        value['requestId'] != identity['requestId'] ||
        value['status'] is! String) {
      throw const ToolboxCryptoException('Invalid save destination response.');
    }
    final name = value['name'];
    if (name != null &&
        (name is! String ||
            name.isEmpty ||
            name.length > 255 ||
            name == '.' ||
            name == '..' ||
            _invalidNameCharacter.hasMatch(name))) {
      throw const ToolboxCryptoException('Invalid save destination name.');
    }
    final displayName = name as String?;
    validateCryptoProviderPathResource(displayName);
    return _DocumentSaveReply(value['status'] as String, displayName);
  }

  Future<void> _cancelNative(Map<String, Object> identity) async {
    try {
      await channel
          .invokeMethod<Object?>('cancelSaveDestination', identity)
          .timeout(const Duration(seconds: 2));
    } on Object {
      // Native lifetime and request checks still quarantine late callbacks.
    }
  }

  static final _invalidNameCharacter = RegExp(r'[/\\\x00-\x1f\x7f]');
  static const _responseKeys = {
    'protocolVersion',
    'requestId',
    'status',
    'name',
  };
  static const _cancelled = ToolboxPickerSaveResult(
    outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
    displayedName: null,
    platformCopyIrrevocable: false,
  );
}

final class _DocumentSaveReply {
  const _DocumentSaveReply(this.status, this.name);
  final String status;
  final String? name;
}
