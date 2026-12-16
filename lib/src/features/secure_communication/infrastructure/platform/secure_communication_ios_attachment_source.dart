import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/services.dart';

import '../../../../core/io/document_source_failure.dart';
import '../../domain/secure_communication_limits.dart';
import '../../../../services/secure_communication_recorded_send.dart';
import '../../../../services/toolbox_picker_interaction.dart';
import '../../../../services/toolbox_platform_file_picker_interaction.dart';

/// Owns an app-private temporary source copied from an Apple security-scoped
/// document URL. The document body never crosses the Flutter channel.
final class SecureCommunicationIosAttachmentSource {
  SecureCommunicationIosAttachmentSource._({
    required this.id,
    required this.path,
    required this.length,
  });

  final String id;
  final String path;
  final int length;
  bool _released = false;

  Future<void> release() async {
    if (_released) return;
    _released = true;
    try {
      await SecureCommunicationIosAttachmentSourcePicker._invoke(
        'release',
        id,
      ).timeout(const Duration(milliseconds: 500));
    } on Object {
      // Native cleanup also runs when the host is closed.
    }
  }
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
    int maxBytes = SecureCommunicationLimits.maxAttachmentBytes,
    Duration pickerTimeout = const Duration(seconds: 60),
  }) async {
    if (!supported) return null;
    if (maxBytes <= 0 ||
        maxBytes > SecureCommunicationLimits.maxAttachmentBytes) {
      throw ArgumentError.value(maxBytes, 'maxBytes');
    }
    final id = SecureCommunicationRecordedSend.newLogicalOperationId();
    SecureCommunicationIosAttachmentSource? source;
    try {
      source =
          await runPurposeBoundPlatformFilePicker<
            SecureCommunicationIosAttachmentSource
          >(
            interactionCoordinator: coordinator,
            purpose: 'communication-attachment-source',
            pickerTimeout: pickerTimeout,
            picker: () async {
              final response = await _invoke(
                'pick',
                id,
                arguments: {'maxBytes': maxBytes},
              );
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
      if (source == null) await _cancel(id);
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

  static Future<void> _cancel(String id) async {
    try {
      await _invoke('cancel', id).timeout(const Duration(milliseconds: 500));
    } on Object {
      // Native request cleanup is bounded by the picker lifecycle.
    }
  }
}
