import 'dart:async';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../../../../core/io/document_source_failure.dart';
import 'attachment_source_cleanup.dart';
import '../../domain/secure_communication_limits.dart';
import '../../../../services/secure_communication_recorded_send.dart';
import '../../../../services/toolbox_picker_interaction.dart';
import '../../../../services/toolbox_platform_file_picker_interaction.dart';

/// Owns the short-lived native source produced by the Android SAF picker.
///
/// The source path is private application storage. Its bytes never cross the
/// Flutter channel; Rust opens the path while preparing the encrypted
/// attachment. Call [release] as soon as native preparation has completed.
final class SecureCommunicationAndroidAttachmentSource {
  SecureCommunicationAndroidAttachmentSource._({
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

  @visibleForTesting
  SecureCommunicationAndroidAttachmentSource.forTesting({
    required this.id,
    required this._path,
    required this.length,
  });

  Future<bool> release() => _cleanup.release(
    () =>
        SecureCommunicationAndroidAttachmentSourcePicker._invoke('release', id),
  );
}

/// Android-only SAF source picker with exact picker ownership semantics.
final class SecureCommunicationAndroidAttachmentSourcePicker {
  SecureCommunicationAndroidAttachmentSourcePicker._();

  static const channel = MethodChannel(
    'app.vocabulary.cipher_vault_toolbox/communication_attachment_source',
  );

  static Future<SecureCommunicationAndroidAttachmentSource?> pick({
    required ToolboxPickerInteractionCoordinator coordinator,
    void Function(AttachmentCleanupNotice)? onCleanup,
    int maxBytes = SecureCommunicationLimits.maxAttachmentBytes,
    Duration pickerTimeout = const Duration(seconds: 60),
  }) async {
    if (!Platform.isAndroid) return null;
    if (maxBytes <= 0 ||
        maxBytes > SecureCommunicationLimits.maxAttachmentBytes) {
      throw ArgumentError.value(maxBytes, 'maxBytes');
    }
    final id = SecureCommunicationRecordedSend.newLogicalOperationId();
    final cleanup = AttachmentPickerCleanup(
      (method) => _invoke(method, id),
      onCleanup,
    );
    SecureCommunicationAndroidAttachmentSource? source;
    try {
      source =
          await runPurposeBoundPlatformFilePicker<
            SecureCommunicationAndroidAttachmentSource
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
              final selected = parseSelectedResponse(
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
                throw const FormatException(
                  'Invalid Android attachment source.',
                );
              }
              return SecureCommunicationAndroidAttachmentSource._(
                id: id,
                path: sourcePath,
                length: file.size,
              );
            },
            disposeMaterialized: (source) => source.release(),
          );
      return source;
    } on TimeoutException {
      throw DocumentSourceFailure.pickerTimedOut;
    } on PlatformException {
      throw DocumentSourceFailure.pickerUnavailable;
    } on MissingPluginException {
      throw DocumentSourceFailure.pickerUnavailable;
    } finally {
      // A selected source is released by its owner after native prepare. Any
      // picker cancellation, timeout, malformed response, or stale lifecycle
      // result must release the native request immediately.
      if (source == null) {
        await cleanup.cancel();
      }
    }
  }

  /// Validates the bounded response before any path is handed to Rust.
  static ({String path, int length})? parseSelectedResponse(
    Map<Object?, Object?> response, {
    required String id,
    required int maxBytes,
  }) {
    if (response['id'] != id) {
      throw const FormatException(
        'Unbound Android attachment source response.',
      );
    }
    switch (response['status']) {
      case 'cancelled':
        return null;
      case 'permissionDenied':
        throw DocumentSourceFailure.documentAccessDenied;
      case 'unavailable':
        throw DocumentSourceFailure.pickerUnavailable;
      case 'busy':
        throw DocumentSourceFailure.pickerBusy;
      case 'readFailed':
        throw DocumentSourceFailure.readFailed;
      case 'cacheUnavailable':
        throw DocumentSourceFailure.cacheUnavailable;
      case 'empty':
        throw DocumentSourceFailure.empty;
      case 'tooLarge':
        throw DocumentSourceFailure.tooLarge;
      case 'invalid':
        throw DocumentSourceFailure.invalidSelection;
      case 'selected':
        break;
      default:
        throw const FormatException(
          'Invalid Android attachment source status.',
        );
    }
    final sourcePath = response['path'];
    final length = response['length'];
    if (sourcePath is! String ||
        sourcePath.isEmpty ||
        sourcePath.length > 4096 ||
        length is! int ||
        length <= 0 ||
        length > maxBytes ||
        maxBytes <= 0 ||
        maxBytes > SecureCommunicationLimits.maxAttachmentBytes) {
      throw const FormatException('Invalid Android attachment source.');
    }
    return (path: sourcePath, length: length);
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
      throw const FormatException(
        'Unbound Android attachment source response.',
      );
    }
    return raw.cast<Object?, Object?>();
  }
}
