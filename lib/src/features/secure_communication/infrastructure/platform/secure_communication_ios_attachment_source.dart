import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/services.dart';

import '../../../../core/io/document_source_failure.dart';
import 'attachment_source_cleanup.dart';
import '../../domain/secure_communication_limits.dart';
import '../../../../services/secure_communication_recorded_send.dart';
import '../../../../services/toolbox_picker_interaction.dart';
import '../../../../services/toolbox_platform_file_picker_interaction.dart';

/// Owns an app-private temporary source copied from an Apple security-scoped
/// document URL. The document body never crosses the Flutter channel.
final class SecureCommunicationIosAttachmentSource {
  SecureCommunicationIosAttachmentSource._({
    required this.id,
    required this._path,
    required this.length,
  });

  final String id;
  final String _path;
  String get path =>
      _cleanup.revoked ? (throw StateError('Attachment is released.')) : _path;
  final int length;
  final _cleanup = AttachmentSourceCleanup();

  Future<bool> release() => _cleanup.release(
    () => SecureCommunicationIosAttachmentSourcePicker._invoke('release', id),
  );
}

final class SecureCommunicationIosAttachmentSourcePicker {
  SecureCommunicationIosAttachmentSourcePicker._();

  static const channel = MethodChannel(
    'app.vocabulary.cipher_vault_toolbox/communication_attachment_source',
  );

  /// Both Apple targets use the same security-scoped temporary-source ABI.
  static bool get supported => Platform.isIOS || Platform.isMacOS;

  static Future<SecureCommunicationIosAttachmentSource?> pick({
    required ToolboxPickerInteractionCoordinator coordinator,
    void Function(AttachmentCleanupNotice)? onCleanup,
    int maxBytes = SecureCommunicationLimits.maxAttachmentBytes,
    Duration pickerTimeout = const Duration(seconds: 60),
  }) async {
    if (!supported) return null;
    if (maxBytes <= 0 ||
        maxBytes > SecureCommunicationLimits.maxAttachmentBytes) {
      throw ArgumentError.value(maxBytes, 'maxBytes');
    }
    final id = SecureCommunicationRecordedSend.newLogicalOperationId();
    final cleanup = AttachmentPickerCleanup(
      (method) => _invoke(method, id),
      onCleanup,
    );
    SecureCommunicationIosAttachmentSource? source;
    try {
      source =
          await runPurposeBoundPlatformFilePicker<
            SecureCommunicationIosAttachmentSource
          >(
            interactionCoordinator: coordinator,
            purpose: 'communication-attachment-source',
            pickerTimeout: pickerTimeout,
            reportPickerTimeout: true,
            picker: () async {
              final response = await _invoke(
                'pick',
                id,
                arguments: {'maxBytes': maxBytes},
              );
              cleanup.observe(response);
              final selected =
                  SecureCommunicationIosAttachmentSourcePicker.parseSelectedResponse(
                    response,
                    id: id,
                    maxBytes: maxBytes,
                  );
              if (selected == null) return null;
              return PlatformFile(
                name: 'secure-communication-source',
                size: selected.length,
                path: selected.path,
              );
            },
            materialize: (file) {
              final sourcePath = file.path;
              if (sourcePath == null ||
                  sourcePath.isEmpty ||
                  file.size <= 0 ||
                  file.size > maxBytes) {
                throw const FormatException('Invalid Apple attachment source.');
              }
              return SecureCommunicationIosAttachmentSource._(
                id: id,
                path: sourcePath,
                length: file.size,
              );
            },
            disposeMaterialized: (value) => value.release(),
          );
      return source;
    } finally {
      if (source == null) await cleanup.cancel();
    }
  }

  static ({String path, int length})? parseSelectedResponse(
    Map<Object?, Object?> response, {
    required String id,
    required int maxBytes,
  }) {
    if (response['id'] != id) {
      throw const FormatException('Unbound Apple attachment source response.');
    }
    switch (response['status']) {
      case 'cancelled':
        return null;
      case 'busy':
        throw DocumentSourceFailure.pickerBusy;
      case 'unavailable':
        throw DocumentSourceFailure.pickerUnavailable;
      case 'invalid':
        throw DocumentSourceFailure.invalidSelection;
      case 'empty':
        throw DocumentSourceFailure.empty;
      case 'tooLarge':
        throw DocumentSourceFailure.tooLarge;
      case 'selected':
        break;
      default:
        throw const FormatException('Invalid Apple attachment source status.');
    }
    final path = response['path'];
    final length = response['length'];
    if (path is! String ||
        path.isEmpty ||
        path.length > 4096 ||
        length is! int ||
        length <= 0 ||
        length > maxBytes ||
        maxBytes <= 0 ||
        maxBytes > SecureCommunicationLimits.maxAttachmentBytes) {
      throw const FormatException('Invalid Apple attachment source.');
    }
    return (path: path, length: length);
  }

  static Future<Map<Object?, Object?>> _invoke(
    String method,
    String id, {
    Map<String, Object?> arguments = const {},
  }) async {
    final raw = await channel.invokeMethod<Object?>(method, {
      'id': id,
      ...arguments,
    });
    if (raw is! Map || raw['id'] != id) {
      throw const FormatException('Unbound Apple attachment source response.');
    }
    return raw.cast<Object?, Object?>();
  }
}
