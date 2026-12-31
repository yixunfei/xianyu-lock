import 'package:flutter/services.dart' show MaxLengthEnforcement;

import 'dart:async';
import 'dart:io' show Platform;
import 'dart:ui' as ui;

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../../features/public_space/public_space.dart';
import '../../../services/picker_cache_copy.dart';
import '../../../services/secure_input/controlled_external_operation_domain.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_external_navigation_interaction.dart';
import '../../../services/toolbox_platform_file_picker_interaction.dart';
import '../../../services/toolbox_secure_clipboard.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';
import '../../pages/toolbox_tool_shell.dart';
import '../../shared/crypto_tool_widgets.dart';
import '../../shared/crypto_picker/crypto_open_picker.dart';
import '../../shared/crypto_picker/crypto_save_support.dart';
import '../../shared/public_share_error_text.dart';
import '../../shared/public_share_panel.dart';
import '../../shared/public_space_download_error_text.dart';
import '../../shared/sensitive_clipboard_coordinator.dart';
import '../../shared/sensitive_ui_operation_epoch.dart';
import 'public_space_upload_source.dart';
import 'public_space_upload_source_models.dart';

typedef ToolboxPublicSpaceUploadAction =
    Future<ToolboxPublicShareResult> Function({
      required ToolboxPublicShareProviderId provider,
      required ToolboxPublicSharePayload payload,
      ToolboxPublicShareCancellationToken? cancellationToken,
    });

typedef ToolboxPublicSpaceFilePicker = Future<PlatformFile?> Function();
typedef ToolboxPublicSpaceUploadSourceFactory =
    Future<ToolboxPublicSpaceUploadSource> Function(PlatformFile file);
typedef ToolboxPublicSpaceSavePicker = Future<String?> Function({
  required String dialogTitle,
  required String fileName,
});

enum ToolboxPublicSpacePageMode { upload, download }

final class ToolboxPublicSpacePage extends StatefulWidget {
  const ToolboxPublicSpacePage({
    required this.registry,
    required this.downloadService,
    required this.uploadAction,
    this.filePicker,
    this.uploadSourceFactory,
    this.savePicker,
    this.initialMode = ToolboxPublicSpacePageMode.upload,
    super.key,
  });

  final ToolboxPublicSpaceConnectorRegistry registry;
  final ToolboxPublicSpaceDownloadService downloadService;
  final ToolboxPublicSpaceUploadAction uploadAction;
  final ToolboxPublicSpaceFilePicker? filePicker;
  final ToolboxPublicSpaceUploadSourceFactory? uploadSourceFactory;
  final ToolboxPublicSpaceSavePicker? savePicker;
  final ToolboxPublicSpacePageMode initialMode;

  @override
  State<ToolboxPublicSpacePage> createState() => _ToolboxPublicSpacePageState();
}

final class _ToolboxPublicSpacePageState extends State<ToolboxPublicSpacePage>
    with WidgetsBindingObserver {
  final TextEditingController _downloadUrlController = TextEditingController();
  final TextEditingController _expectedHashController = TextEditingController();
  final SensitiveClipboardCoordinator _clipboard =
      SensitiveClipboardCoordinator();
  final ToolboxExternalOperationDomain _externalOperationDomain =
      ToolboxExternalOperationDomain(
        scope: 'public-space',
        allowsConcurrentOperations: false,
      );
  late final ToolboxPickerInteractionCoordinator _pickerCoordinator =
      createCryptoPickerInteractionCoordinator(
        operationDomain: _externalOperationDomain,
      );
  late final ToolboxExternalNavigationInteractionCoordinator
  _externalNavigationCoordinator =
      ToolboxExternalNavigationInteractionCoordinator(
        scope: 'public-space-navigation',
        operationDomain: _externalOperationDomain,
      );
  ToolboxPublicSpacePageMode _mode = ToolboxPublicSpacePageMode.upload;
  late ToolboxPublicShareProviderId _uploadProvider;
  ToolboxPublicSpaceUploadSource? _uploadSource;
  PickerCacheCopy? _uploadCopy;
  ToolboxPublicShareResult? _uploadResult;
  ToolboxPublicShareCancellationToken? _uploadCancellation;
  ToolboxPublicShareCancellationToken? _downloadCancellation;
  ToolboxPublicSpaceDownloadResult? _pendingDownload;
  ToolboxPublicSpaceDownloadProgress? _downloadProgress;
  String? _uploadStatus;
  String? _uploadError;
  String? _downloadStatus;
  String? _downloadError;
  String? _savedDownloadName;
  String? _savedDownloadSha256;
  var _uploading = false;
  var _downloading = false;
  var _operationEpoch = 0;
  var _downloadGeneration = 0;

  List<ToolboxPublicShareProviderInfo> get _uploadProviders => widget
      .registry
      .uploadConnectors
      .map((connector) => connector.info)
      .toList(growable: false);

  bool get _busy => _uploading || _downloading;

  @override
  void initState() {
    super.initState();
    _mode = widget.initialMode;
    final providers = _uploadProviders;
    if (providers.isEmpty) {
      throw StateError('The public-space page needs an upload connector.');
    }
    _uploadProvider = providers.first.id;
    WidgetsBinding.instance.addObserver(this);
    final lifecycle = WidgetsBinding.instance.lifecycleState;
    if (lifecycle != null) {
      _pickerCoordinator.updateLifecycle(cryptoPickerHostLifecycle(lifecycle));
      _externalNavigationCoordinator.updateLifecycle(
        externalNavigationHostLifecycle(lifecycle),
      );
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _operationEpoch += 1;
    _pickerCoordinator.dispose();
    _externalNavigationCoordinator.dispose();
    _externalOperationDomain.dispose();
    _uploadCancellation?.cancel();
    unawaited(_uploadCopy?.dispose());
    _downloadCancellation?.cancel();
    final pending = _pendingDownload;
    _pendingDownload = null;
    if (pending != null) {
      unawaited(widget.downloadService.discard(pending));
    }
    _clipboard.dispose();
    _downloadUrlController.dispose();
    _expectedHashController.dispose();
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    _pickerCoordinator.updateLifecycle(cryptoPickerHostLifecycle(state));
    if (shouldClearSensitiveUiForLifecycle(state)) {
      _invalidateDownload();
    }
    _externalNavigationCoordinator.updateLifecycle(
      externalNavigationHostLifecycle(state),
    );
  }

  @override
  void didChangeViewFocus(ui.ViewFocusEvent event) {
    if (!mounted || event.viewId != View.of(context).viewId) {
      return;
    }
    _pickerCoordinator.updateViewFocused(
      event.state == ui.ViewFocusState.focused,
    );
    if (shouldClearSensitiveUiForViewFocus(context, event)) {
      _invalidateDownload();
    }
    _externalNavigationCoordinator.updateViewFocused(
      event.state == ui.ViewFocusState.focused,
    );
  }

  void _invalidateDownload() {
    if (isControlledPickerSoftBoundary(_pickerCoordinator.active)) return;
    _downloadGeneration++;
    _downloadCancellation?.cancel();
    if (!_downloading || !mounted) return;
    setState(() {
      _downloadStatus = null;
      _downloadError = null;
      _downloadProgress = null;
    });
  }

  void _updateState(VoidCallback callback) => setState(callback);

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      title: cryptoToolText(context, 'toolbox.crypto.public_space.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.public_space.subtitle'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: <Widget>[
          _buildTabs(context),
          const SizedBox(height: 16),
          AnimatedSwitcher(
            duration: const Duration(milliseconds: 180),
            child: _mode == ToolboxPublicSpacePageMode.upload
                ? _buildUploadView(context)
                : _buildDownloadView(context),
          ),
        ],
      ),
    );
  }
}

extension _PublicSpacePresentation on _ToolboxPublicSpacePageState {
  Widget _buildTabs(BuildContext context) {
    return ToolboxSurfaceCard(
      padding: const EdgeInsets.all(4),
      child: SegmentedButton<ToolboxPublicSpacePageMode>(
        key: const ValueKey<String>('public_space_mode_tabs'),
        segments: <ButtonSegment<ToolboxPublicSpacePageMode>>[
          ButtonSegment<ToolboxPublicSpacePageMode>(
            value: ToolboxPublicSpacePageMode.upload,
            icon: const Icon(Icons.cloud_upload_outlined),
            label: Text(
              cryptoToolText(context, 'toolbox.crypto.public_space.tab_upload'),
            ),
          ),
          ButtonSegment<ToolboxPublicSpacePageMode>(
            value: ToolboxPublicSpacePageMode.download,
            icon: const Icon(Icons.cloud_download_outlined),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.public_space.tab_download',
              ),
            ),
          ),
        ],
        selected: <ToolboxPublicSpacePageMode>{_mode},
        onSelectionChanged: _busy
            ? null
            : (selection) => _updateState(() => _mode = selection.single),
        showSelectedIcon: false,
      ),
    );
  }

  Widget _buildUploadView(BuildContext context) {
    return Column(
      key: const ValueKey<String>('public_space_upload_view'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        ToolboxSurfaceCard(child: _buildUploadSourcePicker(context)),
        const SizedBox(height: 14),
        ToolboxPublicSharePanel(
          title: cryptoToolText(context, 'toolbox.crypto.public_share.title'),
          riskText: cryptoToolText(context, 'toolbox.crypto.public_share.risk'),
          waitingText: cryptoToolText(
            context,
            'toolbox.crypto.public_space.upload_waiting',
          ),
          uploadLabel: cryptoToolText(
            context,
            'toolbox.crypto.public_share.upload',
          ),
          uploadingLabel: cryptoToolText(
            context,
            'toolbox.crypto.public_share.uploading_short',
          ),
          copyLabel: cryptoToolText(
            context,
            'toolbox.crypto.public_share.copy',
          ),
          openLabel: cryptoToolText(
            context,
            'toolbox.crypto.public_share.open',
          ),
          provider: _uploadProvider,
          providers: _uploadProviders,
          result: _uploadResult,
          busy: _busy,
          uploading: _uploading,
          onProviderChanged: _changeUploadProvider,
          onUpload: () => unawaited(_startUpload()),
          onCopy: () => unawaited(_copyUploadLink()),
          onOpen: () => unawaited(_openUploadLink()),
          formatBytes: _formatBytes,
        ),
        if (_uploading) ...<Widget>[
          const SizedBox(height: 10),
          OutlinedButton.icon(
            onPressed: _cancelUpload,
            icon: const Icon(Icons.close_rounded),
            label: Text(
              cryptoToolText(context, 'toolbox.crypto.public_space.cancel'),
            ),
          ),
        ],
        if (_uploadError != null || _uploadStatus != null) ...<Widget>[
          const SizedBox(height: 12),
          _buildStatusBanner(
            context,
            text: _uploadError ?? _uploadStatus!,
            error: _uploadError != null,
          ),
        ],
      ],
    );
  }

  Widget _buildUploadSourcePicker(BuildContext context) {
    final source = _uploadSource;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, 'toolbox.crypto.public_space.upload_file'),
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 10),
        if (source != null) ...<Widget>[
          Row(
            children: <Widget>[
              const Icon(Icons.insert_drive_file_outlined),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  source.fileName,
                  overflow: TextOverflow.ellipsis,
                  maxLines: 2,
                ),
              ),
              const SizedBox(width: 8),
              Text(_formatBytes(source.sizeBytes)),
            ],
          ),
          const SizedBox(height: 10),
        ],
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            key: const ValueKey<String>('public_space_pick_upload_file'),
            onPressed: _busy ? null : () => unawaited(_pickUploadFile()),
            icon: const Icon(Icons.attach_file_rounded),
            label: Text(
              cryptoToolText(
                context,
                source == null
                    ? 'toolbox.crypto.public_space.select_file'
                    : 'toolbox.crypto.public_space.replace_file',
              ),
            ),
          ),
        ),
      ],
    );
  }

  Widget _buildDownloadView(BuildContext context) {
    final provider = _recognizedDownloadProvider();
    return Column(
      key: const ValueKey<String>('public_space_download_view'),
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        _buildDownloadSafetyNotice(context),
        const SizedBox(height: 14),
        ToolboxSurfaceCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              _buildDownloadInputs(context),
              if (provider != null) ...<Widget>[
                const SizedBox(height: 12),
                _buildProviderDetails(context, provider),
              ],
              if (_downloading) ...<Widget>[
                const SizedBox(height: 14),
                _buildDownloadProgress(context),
              ],
              const SizedBox(height: 14),
              _buildDownloadActions(context),
            ],
          ),
        ),
        if (_downloadError != null || _downloadStatus != null) ...<Widget>[
          const SizedBox(height: 12),
          _buildStatusBanner(
            context,
            text: _downloadError ?? _downloadStatus!,
            error: _downloadError != null,
          ),
        ],
        if (_savedDownloadSha256 != null) ...<Widget>[
          const SizedBox(height: 12),
          _buildSavedDownload(context),
        ],
      ],
    );
  }

  Widget _buildDownloadSafetyNotice(BuildContext context) {
    final theme = Theme.of(context);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: theme.colorScheme.errorContainer.withValues(alpha: 0.45),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(
          color: theme.colorScheme.error.withValues(alpha: 0.4),
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.all(14),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Icon(Icons.gpp_maybe_outlined, color: theme.colorScheme.error),
            const SizedBox(width: 10),
            Expanded(
              child: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.public_space.download_safety',
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildDownloadInputs(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('public_space_download_url'),
          controller: _downloadUrlController,
          enabled: !_busy && widget.downloadService.isSupported,
          keyboardType: TextInputType.url,
          autocorrect: false,
          enableSuggestions: false,
          maxLength: 4096,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.public_space.download_url',
            ),
            prefixIcon: const Icon(Icons.link_rounded),
          ),
          onChanged: _downloadInputChanged,
        ),
        const SizedBox(height: 8),
        TextField(
          key: const ValueKey<String>('public_space_expected_sha256'),
          controller: _expectedHashController,
          onChanged: _downloadInputChanged,
          enabled: !_busy && widget.downloadService.isSupported,
          autocorrect: false,
          enableSuggestions: false,
          maxLength: 64,
          maxLengthEnforcement: MaxLengthEnforcement.none,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.public_space.expected_sha256',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.public_space.expected_sha256_hint',
            ),
            helperMaxLines: 2,
            prefixIcon: const Icon(Icons.fingerprint_rounded),
          ),
        ),
      ],
    );
  }

  void _downloadInputChanged(String _) {
    _updateState(() {
      _downloadGeneration++;
      _savedDownloadName = null;
      _savedDownloadSha256 = null;
      _downloadError = null;
      _downloadStatus = null;
      _downloadProgress = null;
    });
  }

  Widget _buildDownloadActions(BuildContext context) {
    if (!widget.downloadService.isSupported) {
      return Text(
        cryptoToolText(
          context,
          'toolbox.crypto.public_space.error_unsupported_platform',
        ),
      );
    }
    return Row(
      children: <Widget>[
        Expanded(
          child: FilledButton.icon(
            key: const ValueKey<String>('public_space_download_button'),
            onPressed: _busy ? null : () => unawaited(_startDownload()),
            icon: const Icon(Icons.download_rounded),
            label: Text(
              cryptoToolText(context, 'toolbox.crypto.public_space.download'),
            ),
          ),
        ),
        if (_downloading) ...<Widget>[
          const SizedBox(width: 8),
          IconButton.outlined(
            tooltip: cryptoToolText(
              context,
              'toolbox.crypto.public_space.cancel',
            ),
            onPressed: _cancelDownload,
            icon: const Icon(Icons.close_rounded),
          ),
        ],
      ],
    );
  }

  Widget _buildDownloadProgress(BuildContext context) {
    final progress = _downloadProgress;
    final total = progress?.totalBytes;
    final value = total != null && total > 0
        ? (progress!.receivedBytes / total).clamp(0.0, 1.0)
        : null;
    final label = progress == null
        ? cryptoToolText(context, 'toolbox.crypto.public_space.connecting')
        : total == null
        ? _formatBytes(progress.receivedBytes)
        : '${_formatBytes(progress.receivedBytes)} / ${_formatBytes(total)}';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: <Widget>[
        LinearProgressIndicator(value: value),
        const SizedBox(height: 6),
        Text(label, style: Theme.of(context).textTheme.bodySmall),
      ],
    );
  }

  Widget _buildProviderDetails(
    BuildContext context,
    ToolboxPublicShareProviderInfo provider,
  ) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, provider.labelKey),
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 6),
        _providerDetail(context, Icons.info_outline, provider.descriptionKey),
        _providerDetail(
          context,
          Icons.timer_outlined,
          provider.retentionPolicyKey,
        ),
        _providerDetail(
          context,
          Icons.public_off_outlined,
          provider.networkNoticeKey,
          warning: true,
        ),
      ],
    );
  }

  Widget _providerDetail(
    BuildContext context,
    IconData icon,
    String textKey, {
    bool warning = false,
  }) {
    final theme = Theme.of(context);
    final color = warning
        ? theme.colorScheme.error
        : theme.colorScheme.onSurfaceVariant;
    return Padding(
      padding: const EdgeInsets.only(top: 6),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(icon, size: 18, color: color),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              cryptoToolText(context, textKey),
              style: theme.textTheme.bodySmall?.copyWith(color: color),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildStatusBanner(
    BuildContext context, {
    required String text,
    required bool error,
  }) {
    final theme = Theme.of(context);
    final color = error ? theme.colorScheme.error : const Color(0xFF287052);
    return DecoratedBox(
      decoration: BoxDecoration(
        color: color.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(8),
        border: Border.all(color: color.withValues(alpha: 0.35)),
      ),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Row(
          children: <Widget>[
            Icon(
              error ? Icons.error_outline : Icons.check_circle_outline,
              color: color,
            ),
            const SizedBox(width: 8),
            Expanded(
              child: error
                  ? SelectableText(
                      text,
                      key: const ValueKey<String>('public_space_error_details'),
                    )
                  : Text(text),
            ),
          ],
        ),
      ),
    );
  }

  Widget _buildSavedDownload(BuildContext context) {
    return ToolboxSurfaceCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            _savedDownloadName ?? '',
            style: Theme.of(context).textTheme.titleSmall,
          ),
          const SizedBox(height: 8),
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.public_space.sha256_result',
              params: <String, Object?>{'hash': _savedDownloadSha256},
            ),
            style: Theme.of(context).textTheme.bodySmall,
          ),
        ],
      ),
    );
  }
}

extension _PublicSpaceUploadActions on _ToolboxPublicSpacePageState {
  Future<void> _pickUploadFile() async {
    final epoch = ++_operationEpoch;
    PickerCacheCopy? pending;
    try {
      final source =
          await runPurposeBoundPlatformFilePicker<
            ToolboxPublicSpaceUploadSource
          >(
            interactionCoordinator: _pickerCoordinator,
            purpose: 'public-space-upload-source',
            picker: widget.filePicker ?? pickScopedPlatformFile,
            materialize: (file) async {
              final create =
                  widget.uploadSourceFactory ?? createPublicSpaceUploadSource;
              final result = await create(file);
              pending = takePickerCacheCopy(file);
              return result;
            },
            disposeMaterialized: (_) {},
          );
      if (!_isCurrent(epoch) || source == null) {
        return;
      }
      _updateState(() {
        unawaited(_uploadCopy?.dispose());
        _uploadCopy = pending;
        pending = null;
        _uploadSource = source;
        _uploadResult = null;
        _uploadError = null;
        _uploadStatus = null;
      });
    } on Object catch (error) {
      if (_isCurrent(epoch)) {
        _updateState(
          () =>
              _uploadError = publicSpaceUploadDetailedErrorText(context, error),
        );
      }
    } finally {
      await pending?.dispose();
    }
  }

  void _changeUploadProvider(ToolboxPublicShareProviderId provider) {
    _updateState(() {
      if (_busy || provider == _uploadProvider) return;
      _operationEpoch++;
      _clipboard.invalidatePendingFlows();
      _uploadResult = null;
      _uploadProvider = provider;
      _uploadError = null;
      _uploadStatus = null;
    });
  }

  Future<void> _startUpload() async {
    final source = _uploadSource;
    if (source == null) {
      _updateState(() {
        _uploadError = cryptoToolText(
          context,
          'toolbox.crypto.public_space.error_no_upload_file',
        );
      });
      return;
    }
    final before = _operationEpoch;
    final generation = _downloadGeneration;
    final provider = _uploadProvider;
    if (_busy ||
        !await _confirmUpload(source) ||
        !_isCurrent(before) ||
        generation != _downloadGeneration ||
        provider != _uploadProvider ||
        !identical(source, _uploadSource) ||
        _mode != ToolboxPublicSpacePageMode.upload) {
      return;
    }
    final token = ToolboxPublicShareCancellationToken();
    final epoch = ++_operationEpoch;
    _updateState(() {
      _uploading = true;
      _uploadResult = null;
      _uploadCancellation = token;
      _uploadError = null;
      _uploadStatus = cryptoToolText(
        context,
        'toolbox.crypto.public_share.uploading',
      );
    });
    try {
      final result = await widget.uploadAction(
        provider: provider,
        payload: source.createPayload(),
        cancellationToken: token,
      );
      if (token.isCancelled) {
        _setUploadCancelled(epoch, token);
      } else if (_isCurrent(epoch, token: token) &&
          result.provider == provider &&
          provider == _uploadProvider &&
          identical(_uploadSource, source)) {
        _updateState(() {
          _uploadResult = result;
          _uploadStatus = cryptoToolText(
            context,
            'toolbox.crypto.public_share.success',
          );
        });
      } else if (_isCurrent(epoch, token: token)) {
        _updateState(
          () => _uploadStatus = cryptoToolText(
            context,
            'toolbox.crypto.public_space.unverified_receipt',
          ),
        );
      }
    } on ToolboxPublicShareCancelledException {
      _setUploadCancelled(epoch, token);
    } on Object catch (error) {
      if (token.isCancelled) {
        _setUploadCancelled(epoch, token);
      } else if (_isCurrent(epoch, token: token)) {
        _updateState(() {
          _uploadStatus = null;
          _uploadError = publicSpaceUploadDetailedErrorText(context, error);
        });
      }
    } finally {
      if (_isCurrent(epoch, token: token)) {
        _updateState(() {
          _uploading = false;
          _uploadCancellation = null;
        });
      }
    }
  }

  Future<bool> _confirmUpload(ToolboxPublicSpaceUploadSource source) async {
    final provider = _uploadProviders.firstWhere(
      (entry) => entry.id == _uploadProvider,
    );
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(context, 'toolbox.crypto.public_share.warning_title'),
        ),
        content: SingleChildScrollView(
          child: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.public_space.upload_confirm_body',
              params: <String, Object?>{
                'provider': cryptoToolText(context, provider.labelKey),
                'file': source.fileName,
                'size': _formatBytes(source.sizeBytes),
              },
            ),
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.public_space.cancel'),
            ),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.public_share.warning_confirm',
              ),
            ),
          ),
        ],
      ),
    );
    return confirmed == true;
  }

  void _cancelUpload() => _uploadCancellation?.cancel();

  void _setUploadCancelled(
    int epoch,
    ToolboxPublicShareCancellationToken token,
  ) {
    if (_isCurrent(epoch, token: token)) {
      _updateState(() {
        _uploadStatus = cryptoToolText(
          context,
          'toolbox.crypto.public_space.upload_cancelled_unconfirmed',
        );
      });
    }
  }

  Future<void> _copyUploadLink() async {
    final result = _uploadResult;
    if (result == null) {
      return;
    }
    final epoch = _operationEpoch;
    final copied = await _clipboard.copyWithConsent(
      context: context,
      text: result.url.toString(),
      contentClass: ToolboxClipboardContentClass.bearerLink,
      isCurrent: () => _isCurrent(epoch),
    );
    if (copied && _isCurrent(epoch)) {
      _updateState(() {
        _uploadStatus = cryptoToolText(
          context,
          'toolbox.crypto.public_share.link_copied',
        );
      });
    }
  }

  Future<void> _openUploadLink() async {
    final result = _uploadResult;
    if (result == null) {
      return;
    }
    final epoch = _operationEpoch;
    final opened = await runPurposeBoundExternalNavigation(
      coordinator: _externalNavigationCoordinator,
      purpose: 'open-upload-link',
      launch: () => launchUrl(result.url, mode: LaunchMode.externalApplication),
    );
    if (!opened && _isCurrent(epoch) && identical(result, _uploadResult)) {
      _updateState(() {
        _uploadError = cryptoToolText(
          context,
          'toolbox.crypto.public_share.open_failed',
        );
      });
    }
  }
}

extension _PublicSpaceDownloadActions on _ToolboxPublicSpacePageState {
  ToolboxPublicShareProviderInfo? _validatedDownloadProvider() {
    final provider = _recognizedDownloadProvider();
    if (provider == null) {
      _updateState(() {
        _downloadError = cryptoToolText(
          context,
          'toolbox.crypto.public_space.error_unsupported_connector',
        );
      });
      return null;
    }
    if (!isOptionalSha256Valid(_expectedHashController.text)) {
      _updateState(
        () => _downloadError = cryptoToolText(
          context,
          'toolbox.crypto.public_space.sha256_invalid',
        ),
      );
      return null;
    }
    return provider;
  }

  Future<void> _startDownload() async {
    final generation = _downloadGeneration;
    final service = widget.downloadService;
    final provider = _validatedDownloadProvider();
    if (provider == null) return;
    if (!await _confirmDownload(provider) ||
        !mounted ||
        generation != _downloadGeneration) {
      return;
    }
    final token = ToolboxPublicShareCancellationToken();
    final epoch = ++_operationEpoch;
    _beginDownload(token);
    var exporting = false;
    try {
      final result = await service.download(
        url: _downloadUrlController.text,
        expectedSha256: _expectedHashController.text,
        cancellationToken: token,
        onProgress: (progress) =>
            _updateDownloadProgress(epoch, token, progress),
      );
      if (token.isCancelled || !_isCurrent(epoch, token: token)) {
        await service.discard(result);
        if (generation == _downloadGeneration) {
          _setDownloadCancelled(epoch, token);
        }
        return;
      }
      _pendingDownload = result;
      final selectedTarget = await _selectDownloadPath(
        result,
        epoch: epoch,
        token: token,
      );
      if (!_isCurrent(epoch, token: token)) return;
      if (token.isCancelled ||
          (service.requiresExplicitSavePath &&
              selectedTarget.outcome !=
                  ToolboxPickerSavePathOutcome.selected)) {
        await service.discard(result);
        _pendingDownload = null;
        if (generation == _downloadGeneration) {
          _setDownloadCancelled(epoch, token);
        }
        return;
      }
      exporting = true;
      final exported = await service.export(
        download: result,
        selectedPath: selectedTarget.path,
        cancellationToken: token,
      );
      _pendingDownload = null;
      // Commit can precede cancellation while the gateway cleans up.
      if (generation == _downloadGeneration &&
          _isCurrent(epoch, token: token)) {
        _setDownloadSucceeded(exported, result);
      }
    } on ToolboxPublicShareCancelledException {
      await _discardPendingDownload();
      if (generation == _downloadGeneration) {
        _setDownloadCancelled(epoch, token);
      }
    } on Object catch (error) {
      await _discardPendingDownload();
      if (generation == _downloadGeneration &&
          _isCurrent(epoch, token: token)) {
        _updateState(() {
          _downloadError =
              exporting &&
                  (token.isCancelled ||
                      error is! ToolboxPublicSpaceDownloadException)
              ? cryptoToolText(
                  context,
                  'toolbox.crypto.common.export_indeterminate',
                )
              : publicSpaceDownloadDetailedErrorText(context, error);
        });
      }
    } finally {
      if (_isCurrent(epoch, token: token)) {
        _updateState(() {
          _downloading = false;
          _downloadCancellation = null;
        });
      }
    }
  }

  void _beginDownload(ToolboxPublicShareCancellationToken token) {
    _updateState(() {
      _downloading = true;
      _downloadCancellation = token;
      _downloadProgress = null;
      _downloadError = null;
      _downloadStatus = cryptoToolText(
        context,
        'toolbox.crypto.public_space.connecting',
      );
      _savedDownloadName = null;
      _savedDownloadSha256 = null;
    });
  }

  Future<ToolboxPickerSavePathResult> _selectDownloadPath(
    ToolboxPublicSpaceDownloadResult result, {
    required int epoch,
    required ToolboxPublicShareCancellationToken token,
  }) async {
    if (!widget.downloadService.requiresExplicitSavePath) {
      return const ToolboxPickerSavePathResult(
        outcome: ToolboxPickerSavePathOutcome.fallbackRequired,
      );
    }
    final selected = await pickCryptoSavePathPurposeBound(
      interactionCoordinator: _pickerCoordinator,
      purpose: 'public-space-download-save',
      dialogTitle: cryptoToolText(
        context,
        'toolbox.crypto.public_space.save_dialog',
      ),
      fileName: result.fileName,
      extension: _publicSpaceFileExtension(result.fileName),
      isCurrent: () => !token.isCancelled && _isCurrent(epoch, token: token),
      pickerForTesting: widget.savePicker == null
          ? null
          : ({
              required String dialogTitle,
              required String fileName,
              required String extension,
            }) => widget.savePicker!(
              dialogTitle: dialogTitle,
              fileName: fileName,
            ),
    );
    return selected;
  }

  void _updateDownloadProgress(
    int epoch,
    ToolboxPublicShareCancellationToken token,
    ToolboxPublicSpaceDownloadProgress progress,
  ) {
    if (!token.isCancelled && _isCurrent(epoch, token: token)) {
      _updateState(() => _downloadProgress = progress);
    }
  }

  Future<bool> _confirmDownload(ToolboxPublicShareProviderInfo provider) async {
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.public_space.download_confirm_title',
          ),
        ),
        content: SingleChildScrollView(
          child: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.public_space.download_confirm_body',
              params: <String, Object?>{
                'provider': cryptoToolText(context, provider.labelKey),
              },
            ),
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.public_space.cancel'),
            ),
          ),
          FilledButton.icon(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            icon: const Icon(Icons.download_rounded),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.public_space.confirm_download',
              ),
            ),
          ),
        ],
      ),
    );
    return confirmed == true;
  }

  void _cancelDownload() => _downloadCancellation?.cancel();

  Future<void> _discardPendingDownload() async {
    final pending = _pendingDownload;
    _pendingDownload = null;
    if (pending != null) {
      await widget.downloadService.discard(pending);
    }
  }

  void _setDownloadCancelled(
    int epoch,
    ToolboxPublicShareCancellationToken token,
  ) {
    if (_isCurrent(epoch, token: token)) {
      _updateState(() {
        _downloadStatus = cryptoToolText(
          context,
          'toolbox.crypto.public_space.cancelled',
        );
      });
    }
  }

  void _setDownloadSucceeded(
    ToolboxPublicSpaceExportResult exported,
    ToolboxPublicSpaceDownloadResult result,
  ) {
    _updateState(() {
      _savedDownloadName = exported.displayedName;
      _savedDownloadSha256 = result.sha256;
      _downloadStatus = cryptoToolText(
        context,
        'toolbox.crypto.public_space.download_saved',
        params: <String, Object?>{'file': exported.displayedName},
      );
      if (!widget.downloadService.requiresExplicitSavePath &&
          (Platform.isAndroid || Platform.isIOS)) {
        final guide = cryptoToolText(context, 'toolbox.crypto.outputs.locate');
        _downloadStatus = '$_downloadStatus\n$guide';
      }
    });
  }

  ToolboxPublicShareProviderInfo? _recognizedDownloadProvider() {
    final uri = Uri.tryParse(_downloadUrlController.text.trim());
    if (uri == null) {
      return null;
    }
    try {
      return widget.registry.resolveDownload(uri)?.connector.info;
    } on Object {
      return null;
    }
  }

  bool _isCurrent(int epoch, {ToolboxPublicShareCancellationToken? token}) {
    return mounted &&
        epoch == _operationEpoch &&
        (token == null ||
            identical(token, _uploadCancellation) ||
            identical(token, _downloadCancellation));
  }
}

String _publicSpaceFileExtension(String fileName) {
  final lastDot = fileName.lastIndexOf('.');
  if (lastDot <= 0 || lastDot == fileName.length - 1) {
    return 'bin';
  }
  final extension = fileName.substring(lastDot + 1).toLowerCase();
  return RegExp(r'^[a-z0-9]{1,16}$').hasMatch(extension) ? extension : 'bin';
}

String _formatBytes(int bytes) {
  if (bytes < 1024) {
    return '$bytes B';
  }
  var value = bytes / 1024;
  const units = <String>['KiB', 'MiB', 'GiB'];
  var unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return '${value.toStringAsFixed(value >= 10 ? 0 : 1)} ${units[unit]}';
}
