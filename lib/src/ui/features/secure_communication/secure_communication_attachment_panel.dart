import '../../../i18n/app_i18n.dart';

import 'dart:async';
import 'dart:typed_data';
import 'dart:io';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:path/path.dart' as path;

import '../../../features/secure_communication/infrastructure/native/secure_communication_attachments.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native_protected_message.dart';
import '../../../features/secure_communication/infrastructure/platform/attachment_source_cleanup.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_android_attachment_source.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_ios_attachment_source.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_platform_file_picker_interaction.dart';
import '../../shared/crypto_picker/crypto_save_support.dart';
import '../../shared/crypto_picker/document_source_access.dart';
import 'secure_communication_attachment_workspace.dart';
import 'secure_communication_attachment_export.dart';
import 'secure_communication_attachment_network_dialog.dart';
import '../../../features/secure_communication/application/attachment_routes.dart';
import '../../../features/secure_communication/application/attachment_transfer_ports.dart';
import '../../../features/secure_communication/application/communication_operation_result.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_attachment_network.dart';
import 'secure_communication_operation_status.dart';

/// Lives inside the existing session owner. Collapsing it preserves the native
/// source handle; destroying the panel releases it, retaining encrypted state.
final class SecureCommunicationAttachmentPanel extends StatefulWidget {
  const SecureCommunicationAttachmentPanel({
    super.key,
    required this.storageRoot,
    required this.sessionKey,
    required this.coordinator,
    required this.isCurrent,
    required this.revalidate,
    required this.sendManifest,
    required this.runExclusive,
    required this.enabled,
    this.managementOnly = false,
    this.pickSource,
  });
  final String storageRoot;
  final String sessionKey;
  final ToolboxPickerInteractionCoordinator coordinator;
  final bool Function() isCurrent;
  final Future<void> Function() revalidate;
  final bool enabled;
  final bool managementOnly;
  final Future<AttachmentSourceLease?> Function(
    void Function(AttachmentCleanupNotice) onCleanup,
  )?
  pickSource;
  final Future<void> Function(Future<void> Function()) runExclusive;
  final Future<void> Function(SecureCommunicationNativeProtectedMessage)
  sendManifest;

  @override
  State<SecureCommunicationAttachmentPanel> createState() =>
      _AttachmentPanelState();
}

class _AttachmentPanelState extends State<SecureCommunicationAttachmentPanel> {
  SecureCommunicationAttachment? _attachment;
  AttachmentProgress? _progress;
  List<String> _entries = [];
  String? _selected;
  String? _status;
  bool _statusError = false;
  AttachmentCleanupNotice? _sourceCleanup;
  bool _busy = false;
  String? _operationSession;
  AttachmentNetworkSettings? _networkSettings;
  AttachmentRoutes? _routes;
  SecureAttachmentNetwork? _network;
  int _networkCompleted = 0;
  AttachmentMetadata? _metadata;
  AttachmentMetadata? _pendingManifest;
  bool _cancelling = false;
  AppI18n get _i18n => AppI18n(Localizations.localeOf(context).languageCode);
  SecureCommunicationAttachmentWorkspace get workspace =>
      SecureCommunicationAttachmentWorkspace(
        widget.storageRoot,
        widget.sessionKey,
      );

  @override
  void dispose() {
    _network?.close();
    _attachment?.dispose();
    super.dispose();
  }

  @override
  void didUpdateWidget(covariant SecureCommunicationAttachmentPanel oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.sessionKey != widget.sessionKey ||
        oldWidget.storageRoot != widget.storageRoot) {
      _clearSelection();
      _sourceCleanup = null;
      _entries = [];
    }
  }

  void _clearSelection([String? selected]) {
    _network?.close();
    _network = null;
    _routes = null;
    _networkSettings = null;
    _networkCompleted = 0;
    _status = null;
    _statusError = false;
    _attachment?.dispose();
    _attachment = null;
    _progress = null;
    _metadata = null;
    _selected = selected;
    _pendingManifest = null;
    _cancelling = false;
  }

  Future<void> _refresh() async {
    final entries = await workspace.entries();
    _check();
    _entries = entries;
    if (_selected != null && !_entries.contains(_selected)) _clearSelection();
  }

  void _updateState(VoidCallback update) => setState(update);

  Future<void> _run(Future<void> Function() operation) async {
    if (_busy || !widget.enabled) {
      return;
    }
    final session = widget.sessionKey;
    setState(() {
      _busy = true;
      _status = null;
      _statusError = false;
      if (_sourceCleanup == AttachmentCleanupNotice.retried) {
        _sourceCleanup = null;
      }
    });
    _operationSession = session;
    try {
      await widget.runExclusive(() async {
        await widget.revalidate();
        _check();
        try {
          try {
            await operation();
          } finally {
            if (_cancelling) await _finishCancellation();
          }
          _check();
          await widget.revalidate();
          _check();
          await _refresh();
          _status ??= _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.completed_refresh_and_select_an_attachment_after_receiving',
          );
        } on Object catch (error) {
          // runExclusive consumes failures to render the outer banner. Set
          // the same outcome locally before propagating to that owner.
          if (mounted && widget.sessionKey == session && widget.isCurrent()) {
            _status = communicationOperationError(error, i18n: _i18n);
            _statusError = true;
          }
          rethrow;
        }
      });
    } on Object catch (error) {
      if (mounted && widget.sessionKey == session) {
        _status ??= communicationOperationError(error, i18n: _i18n);
        _statusError = true;
      }
    } finally {
      _operationSession = null;
      if (mounted) {
        setState(() => _busy = false);
      }
    }
  }

  void _check() {
    if (!mounted ||
        _operationSession != widget.sessionKey ||
        !widget.isCurrent()) {
      _attachment?.dispose();
      _attachment = null;
      throw StateError('Attachment session changed or was revoked.');
    }
  }

  Future<T> _native<T>(Future<T> Function() action) async {
    _check();
    Future<void>? refreshing;
    Object? renewalError;
    final timer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (refreshing != null || !mounted) {
        return;
      }
      refreshing = widget
          .revalidate()
          .then((_) {
            _check();
          })
          .catchError((Object error) {
            renewalError = error;
            _attachment?.dispose();
            _attachment = null;
          })
          .whenComplete(() => refreshing = null);
    });
    try {
      final result = await action();
      if (refreshing case final renewal?) {
        await renewal;
      }
      _check();
      if (renewalError != null) {
        throw renewalError!;
      }
      return result;
    } finally {
      timer.cancel();
      if (refreshing case final renewal?) {
        await renewal;
      }
    }
  }

  Future<String?> _pick() => runPurposeBoundPlatformFilePicker<String>(
    interactionCoordinator: widget.coordinator,
    purpose: 'communication-attachment-source',
    reportPickerTimeout: true,
    picker: () async => (await FilePicker.pickFiles(
      lockParentWindow: true,
      withData: false,
      withReadStream: false,
    ))?.files.single,
    materialize: (file) => file.path,
    disposeMaterialized: (_) {},
  );

  Future<AttachmentSourceLease?> _pickAttachmentSource(
    void Function(AttachmentCleanupNotice) onCleanup,
  ) async {
    if (Platform.isAndroid) {
      final coordinator = widget.coordinator;
      final source = await pickWithDocumentAccessRetry(
        context,
        coordinator: coordinator,
        isCurrent: () =>
            _operationSession == widget.sessionKey &&
            identical(coordinator, widget.coordinator) &&
            widget.isCurrent(),
        pick: () => SecureCommunicationAndroidAttachmentSourcePicker.pick(
          coordinator: coordinator,
          onCleanup: onCleanup,
        ),
      );
      if (source == null) return null;
      return AttachmentSourceLease(source.path, release: source.release);
    }
    if (SecureCommunicationIosAttachmentSourcePicker.supported) {
      final source = await SecureCommunicationIosAttachmentSourcePicker.pick(
        coordinator: widget.coordinator,
        onCleanup: onCleanup,
      );
      if (source == null) return null;
      return AttachmentSourceLease(source.path, release: source.release);
    }
    final source = await _pick();
    if (source == null) return null;
    return AttachmentSourceLease(source);
  }

  Future<void> _prepare() async {
    final root = widget.storageRoot;
    final session = widget.sessionKey;
    void recordCleanup(AttachmentCleanupNotice notice) {
      // Losing focus cancels the operation, but cleanup still belongs to
      // this session. A later source cannot confirm an older deletion.
      if (mounted &&
          widget.storageRoot == root &&
          widget.sessionKey == session &&
          _sourceCleanup != AttachmentCleanupNotice.unconfirmed) {
        setState(() => _sourceCleanup = notice);
      }
    }

    final AttachmentSourceLease? picked;
    try {
      picked = await (widget.pickSource ?? _pickAttachmentSource)(
        recordCleanup,
      );
    } on TimeoutException {
      throw CommunicationOperationIssue.pickerTimeout;
    }
    final source = picked;
    if (source == null) {
      _check();
      throw CommunicationOperationIssue.cancelled;
    }
    try {
      _check();
      await widget.revalidate();
      _check();
      final owner = workspace;
      final selected = await owner.createDirectory();
      try {
        _check();
        _clearSelection(selected);
        final attachment = _attachment =
            SecureCommunicationAttachment.allocate();
        await _native(
          () => source.read(
            (path) => attachment.prepare(directory: selected, source: path),
          ),
        );
        _progress = await _native(attachment.progress);
        _metadata = await _native(attachment.metadata);
        await _refresh();
      } on Object {
        if (_selected == selected) _clearSelection();
        await owner.cleanupAfterFailure(selected);
        rethrow;
      }
    } finally {
      // Also release when setup or session checks fail before the reader runs.
      if (!await source.close()) {
        recordCleanup(AttachmentCleanupNotice.unconfirmed);
      }
    }
    await _send();
  }

  Future<void> _send() async {
    _check();
    final attachment = _attachment!;
    final metadata = _metadata!;
    final source = attachment.manifestSource();
    try {
      await widget.sendManifest(source);
      _check();
    } on CommunicationOperationIssue catch (error) {
      if (error == CommunicationOperationIssue.epochUpdatePending) {
        await _native(() => attachment.setManifestPending(true));
        _pendingManifest = metadata;
      }
      rethrow;
    } finally {
      source.dispose();
    }
  }

  Future<void> _retryManifest() async {
    final pending = _pendingManifest!;
    final attachment = _attachment!;
    final selection = _selected!;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.retry_manifest',
          ),
        ),
        content: _fileMetadata(pending),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(context, true),
            child: Text(MaterialLocalizations.of(context).okButtonLabel),
          ),
        ],
      ),
    );
    if (confirmed != true) throw CommunicationOperationIssue.cancelled;
    _check();
    await widget.revalidate();
    _check();
    if (selection != _selected ||
        !identical(attachment, _attachment) ||
        !identical(pending, _metadata) ||
        pending.receiving) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    // Consume the anchored intent before sending. Only a confirmed epoch
    // deferral can arm it again. Unknown commits use command recovery.
    await _native(() => attachment.setManifestPending(false));
    _pendingManifest = null;
    await _send();
  }

  Future<void> _recover() async {
    _clearSelection(_selected);
    _attachment = SecureCommunicationAttachment.allocate();
    final attachment = _attachment!;
    await _native(() => attachment.recover(_selected!));
    _progress = await _native(attachment.progress);
    _metadata = await _native(attachment.metadata);
    if (await _native(attachment.manifestPending)) _pendingManifest = _metadata;
  }

  Future<void> _configureNetwork() async {
    final settings = await showAttachmentNetworkDialog(context);
    _check();
    if (settings == null) {
      throw CommunicationOperationIssue.cancelled;
    }
    final source = await _pick();
    _check();
    if (source == null) {
      throw CommunicationOperationIssue.cancelled;
    }
    final file = File(source);
    if (await file.length() > AttachmentRoutes.maximumDescriptorBytes) {
      throw const FormatException('Attachment routes too large.');
    }
    _check();
    final input = await file.open();
    final Uint8List bytes;
    try {
      bytes = await input.read(AttachmentRoutes.maximumDescriptorBytes + 1);
    } finally {
      await input.close();
    }
    _check();
    final routes = AttachmentRoutes.decode(bytes);
    final metadata = await _native(_attachment!.metadata);
    _check();
    routes.validate(metadata);
    _network?.close();
    _network = null;
    _networkSettings = settings;
    _routes = routes;
    _networkCompleted = 0;
  }

  Future<void> _transferNetwork() async {
    final settings = _networkSettings!;
    final routes = _routes!;
    final network = SecureAttachmentNetwork.pinned(
      routes: routes,
      endpoint: settings.endpoint,
      certificatePem: settings.certificate,
    );
    setState(() => _network = network);
    try {
      await network.transfer(
        attachment: _attachment!,
        revalidate: () async {
          await widget.revalidate();
          _check();
        },
        isCurrent: () =>
            mounted &&
            widget.isCurrent() &&
            _operationSession == widget.sessionKey,
        onProgress: (completed, _) {
          if (mounted) {
            setState(() => _networkCompleted = completed);
          }
        },
      );
      _check();
      _progress = await _native(_attachment!.progress);
      if (_networkCompleted < routes.chunkCount) {
        _status = _i18n.t(
          'toolbox.crypto.secure_communication.attachment_panel.resume_batch',
          params: {'done': _networkCompleted, 'total': routes.chunkCount},
        );
      }
    } finally {
      network.close();
      if (mounted && identical(_network, network)) {
        setState(() => _network = null);
      }
    }
  }

  Future<void> _import() async {
    final source = await _pick();
    _check();
    if (source == null) {
      throw CommunicationOperationIssue.cancelled;
    }
    await widget.revalidate();
    _check();
    final attachment = _attachment!;
    await _native(() => attachment.importCiphertext(source));
    _progress = await _native(attachment.progress);
  }

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(
        _i18n.t(
          'toolbox.crypto.secure_communication.attachment_panel.decrypted_export_creates_an_ordinary_file_choose_a',
        ),
      ),
      if (_entries.isNotEmpty)
        Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.quota',
            params: {
              'used': _entries.length,
              'limit': SecureCommunicationAttachmentWorkspace.capacity,
            },
          ),
        ),
      if (_entries.isNotEmpty)
        DropdownButtonFormField<String>(
          isExpanded: true,
          initialValue: _entries.contains(_selected) ? _selected : null,
          items: _entries
              .map(
                (entry) => DropdownMenuItem(
                  value: entry,
                  child: Text(path.basename(entry)),
                ),
              )
              .toList(),
          onChanged: _busy || !widget.enabled
              ? null
              : (value) => setState(() => _clearSelection(value)),
        ),
      if (_progress case final progress?)
        Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.receive_progress',
            params: {
              'length': progress.length,
              'next': progress.next,
              'chunks': progress.chunks,
            },
          ),
        ),
      _controls(),
      if (_sourceCleanup case final notice? when widget.isCurrent())
        _cleanupMessage(notice),
      if (_metadata case final metadata?) _fileMetadata(metadata),
      if (!widget.managementOnly) _networkControls(),
      if (_busy) const LinearProgressIndicator(),
      if (_status != null) _statusMessage(_status!, error: _statusError),
    ],
  );
}

extension _AttachmentManagement on _AttachmentPanelState {
  Future<void> _cancelAttachment() async {
    final attachment = _attachment;
    if (attachment == null) return;
    final cancel = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.cancel_attachment',
          ),
        ),
        content: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.cancellation_permanently_invalidates_this_attachment_pause_the_network',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.attachment_panel.keep',
              ),
            ),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: Theme.of(context).colorScheme.error,
              foregroundColor: Theme.of(context).colorScheme.onError,
            ),
            onPressed: () => Navigator.pop(context, true),
            child: Text(
              _i18n.t(
                'toolbox.crypto.secure_communication.attachment_panel.cancel_permanently',
              ),
            ),
          ),
        ],
      ),
    );
    if (cancel != true ||
        !mounted ||
        !identical(attachment, _attachment) ||
        !widget.isCurrent()) {
      return;
    }
    if (!_busy) {
      await _run(() async {
        if (!identical(attachment, _attachment)) {
          throw CommunicationOperationIssue.sessionMismatch;
        }
        attachment.cancel();
        await _finishCancellation();
      });
      return;
    }
    if (_operationSession != widget.sessionKey) return;
    if (_network != null) {
      unawaited(_network!.pause());
    }
    attachment.cancel();
    _updateState(() {
      _cancelling = true;
      _status = _i18n.t(
        'toolbox.crypto.secure_communication.attachment_panel.cancellation_requested_waiting_for_the_current_chunk',
      );
      _statusError = false;
    });
  }

  Future<void> _finishCancellation() async {
    _check();
    final selected = _selected!;
    _clearSelection(selected);
    await _reclaimSelected();
  }

  Future<void> _reclaimSelected() async {
    if (!await workspace.reclaimInactive(_selected!)) {
      throw const AttachmentStillActive();
    }
    _check();
    _clearSelection();
    await _refresh();
    _status = _i18n.t(
      'toolbox.crypto.secure_communication.attachment_panel.reclaimed',
    );
  }

  Widget _fileMetadata(AttachmentMetadata metadata) => SelectableText(
    _i18n.t(
      'toolbox.crypto.secure_communication.attachment_panel.file_metadata',
      params: {
        'id': metadata.fileId
            .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
            .join(),
        'length': metadata.plaintextBytes,
        'chunkBytes': metadata.chunkBytes,
      },
    ),
  );
}

/// Renders local and network actions while the State owns operation lifetimes.
extension _AttachmentActionPresentation on _AttachmentPanelState {
  Widget _cleanupMessage(AttachmentCleanupNotice notice) {
    final pending = notice == AttachmentCleanupNotice.unconfirmed;
    return _statusMessage(
      _i18n.t(
        pending
            ? 'toolbox.crypto.secure_communication.attachment_panel.source_cleanup_unconfirmed'
            : 'toolbox.crypto.secure_communication.attachment_panel.source_cleanup_retried',
      ),
      error: pending,
    );
  }

  Widget _statusMessage(String message, {required bool error}) => Semantics(
    liveRegion: true,
    child: Text(
      message,
      style: error
          ? TextStyle(color: Theme.of(context).colorScheme.error)
          : null,
    ),
  );

  Future<void> _pauseNetwork(SecureAttachmentNetwork network) async {
    if (!mounted || !identical(_network, network)) return;
    try {
      await network.pause();
    } on Object catch (error) {
      if (!mounted || !identical(_network, network)) return;
      _updateState(() {
        _statusError = true;
        _status = communicationOperationError(error, i18n: _i18n);
      });
    }
  }

  Widget _networkControls() => Wrap(
    spacing: 8,
    runSpacing: 8,
    children: [
      if (_progress != null)
        OutlinedButton(
          onPressed: _busy || !widget.enabled
              ? null
              : () => _run(_configureNetwork),
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.attachment_panel.configure_network_import_routes',
            ),
          ),
        ),
      if (_routes != null)
        OutlinedButton(
          onPressed: _busy || !widget.enabled
              ? null
              : () => _run(_transferNetwork),
          child: Text(
            _progress!.receiving
                ? _i18n.t(
                    'toolbox.crypto.secure_communication.attachment_panel.download_resume',
                  )
                : _i18n.t(
                    'toolbox.crypto.secure_communication.attachment_panel.upload_resume',
                  ),
          ),
        ),
      if (_network case final network?)
        TextButton(
          onPressed: () => _pauseNetwork(network),
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.attachment_panel.pause_network',
            ),
          ),
        ),
      if (_routes != null) Text('$_networkCompleted / ${_routes!.chunkCount}'),
    ],
  );

  Widget _controls() => Wrap(
    spacing: 8,
    runSpacing: 8,
    children: [
      OutlinedButton(
        onPressed: _busy || !widget.enabled || widget.managementOnly
            ? null
            : () => _run(_prepare),
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.choose_attachment_and_send_manifest',
          ),
        ),
      ),
      if (!widget.managementOnly &&
          _pendingManifest != null &&
          identical(_pendingManifest, _metadata) &&
          _attachment != null)
        OutlinedButton(
          key: const ValueKey('communication_attachment_retry_manifest'),
          onPressed: _busy || !widget.enabled
              ? null
              : () => _run(_retryManifest),
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.attachment_panel.retry_manifest',
            ),
          ),
        ),
      OutlinedButton(
        onPressed: _busy || !widget.enabled ? null : () => _run(() async {}),
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.refresh',
          ),
        ),
      ),
      OutlinedButton(
        onPressed: _busy || !widget.enabled || _selected == null
            ? null
            : () => _run(_recover),
        child: Text(
          _i18n.t(
            'toolbox.crypto.secure_communication.attachment_panel.recover_selected_attachment',
          ),
        ),
      ),
      if (_selected != null && _progress == null)
        OutlinedButton(
          onPressed: _busy || !widget.enabled
              ? null
              : () => _run(() async {
                  _clearSelection(_selected);
                  await _reclaimSelected();
                }),
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.attachment_panel.reclaim',
            ),
          ),
        ),
      if (_progress != null && !widget.managementOnly)
        OutlinedButton(
          onPressed: _busy || !widget.enabled ? null : () => _run(_export),
          child: Text(
            _progress!.receiving
                ? _i18n.t(
                    'toolbox.crypto.secure_communication.attachment_panel.export_decrypted_file',
                  )
                : _i18n.t(
                    'toolbox.crypto.secure_communication.attachment_panel.export_ciphertext_file',
                  ),
          ),
        ),
      if (_progress?.receiving == true && !widget.managementOnly)
        OutlinedButton(
          onPressed: _busy || !widget.enabled ? null : () => _run(_import),
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.attachment_panel.import_ciphertext_file',
            ),
          ),
        ),
      if (_attachment != null && (_progress != null || _busy))
        TextButton(
          onPressed: _cancelling || (!_busy && !widget.enabled)
              ? null
              : _cancelAttachment,
          child: Text(
            _i18n.t(
              'toolbox.crypto.secure_communication.attachment_panel.cancel_attachment_21',
            ),
          ),
        ),
    ],
  );
}

extension _AttachmentExport on _AttachmentPanelState {
  Future<String?> _savePath(bool plaintext) async {
    final result = await pickCryptoSavePathPurposeBound(
      interactionCoordinator: widget.coordinator,
      purpose: 'communication-attachment-export',
      dialogTitle: plaintext
          ? _i18n.t(
              'toolbox.crypto.secure_communication.attachment_panel.export_decrypted_attachment_ordinary_file',
            )
          : _i18n.t(
              'toolbox.crypto.secure_communication.attachment_panel.export_attachment_ciphertext',
            ),
      fileName: plaintext ? 'attachment.bin' : 'attachment.cvtatt',
      extension: plaintext ? 'bin' : 'cvtatt',
      isCurrent: widget.isCurrent,
    );
    if (result.outcome == ToolboxPickerSavePathOutcome.fallbackRequired) {
      final target = await uniqueCryptoFallbackPath(
        segments: const ['CommunicationAttachments'],
        fileName: plaintext ? 'attachment.bin' : 'attachment.cvtatt',
        cancellationCheckpoint: _check,
      );
      _check();
      if (!mounted) return null;
      final accepted = await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(
            _i18n.t(
              plaintext
                  ? 'toolbox.crypto.secure_communication.attachment_panel.export_decrypted_attachment_ordinary_file'
                  : 'toolbox.crypto.secure_communication.attachment_panel.export_attachment_ciphertext',
            ),
          ),
          content: SelectableText(target),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: Text(MaterialLocalizations.of(context).cancelButtonLabel),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(MaterialLocalizations.of(context).okButtonLabel),
            ),
          ],
        ),
      );
      return accepted == true ? target : null;
    }
    return result.path;
  }

  Future<void> _export() async {
    final plaintext = _progress!.receiving;
    final destination = await _savePath(plaintext);
    _check();
    final attachment = _attachment!;
    final saved = await exportVerifiedAttachment(
      destination: destination,
      plaintextBytes: plaintext ? _metadata!.plaintextBytes : null,
      publish: (target) async {
        await widget.revalidate();
        _check();
        await _native(
          () => plaintext
              ? attachment.exportPlaintext(target)
              : attachment.exportCiphertext(target),
        );
      },
    );
    _check();
    _status = _i18n.t(
      'toolbox.crypto.secure_communication.attachment_panel.saved_path',
      params: {'path': saved},
    );
  }
}
