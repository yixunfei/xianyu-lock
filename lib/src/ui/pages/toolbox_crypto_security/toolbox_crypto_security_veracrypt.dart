import '../../shared/secure_memory_consent_coordinator.dart';
import '../../features/veracrypt/veracrypt_page_base.dart';
import '../../features/veracrypt/veracrypt_page_contracts.dart';
import '../../features/veracrypt/veracrypt_page_creation.dart';
import '../../features/veracrypt/veracrypt_page_create_destination.dart';
import '../../features/veracrypt/veracrypt_page_dependencies.dart';
import '../../features/veracrypt/veracrypt_page_export.dart';
import '../../features/veracrypt/veracrypt_page_external_edit.dart';
import '../../features/veracrypt/veracrypt_page_filesystem.dart';
import '../../features/veracrypt/veracrypt_page_key_file.dart';
import '../../features/veracrypt/veracrypt_page_lifecycle.dart';
import '../../features/veracrypt/veracrypt_page_sensitive_resources.dart';
import '../../features/veracrypt/veracrypt_page_sensitive_lifecycle.dart';
import '../../features/veracrypt/veracrypt_page_quick_lock.dart';
import '../../features/veracrypt/veracrypt_page_management.dart';
import '../../features/veracrypt/veracrypt_page_selection.dart';
import '../../features/veracrypt/veracrypt_page_status.dart';
import '../../features/veracrypt/veracrypt_page_streaming_creation.dart';
import '../../features/veracrypt/veracrypt_page_unlock.dart';
import '../../features/veracrypt/veracrypt_page_workspace.dart';
import 'toolbox_crypto_security_veracrypt_widgets.dart';
import 'toolbox_crypto_security_veracrypt_workspace_widgets.dart';
import 'toolbox_crypto_security_veracrypt_management_widgets.dart';
import 'toolbox_crypto_security_veracrypt_tabs.dart';
import 'toolbox_crypto_security_veracrypt_form_sections.dart';
import 'toolbox_security_work_admission.dart';

import '../../features/veracrypt/veracrypt_hidden_write_prompt.dart';
import 'toolbox_crypto_security_veracrypt_credentials.dart';

Widget buildVeraCryptToolPage() => const _VeraCryptToolPage();
const Duration _veraCryptOpenPickerTimeout = Duration(seconds: 60);
const Duration _veraCryptOpenPickerAdoptionTimeout = Duration(seconds: 10);
@visibleForTesting
Widget buildVeraCryptToolPageForTesting({
  ToolboxSecurityWorkAdmissionController? admissionController,
  CryptoSavePickerForTesting? savePicker,
  CryptoSavePathPickerForTesting? savePathPicker,
  CryptoLocalSaveForTesting? localSave,
  Directory? fallbackExportDirectory,
  bool? platformWritesSaveBytes,
  bool? webDownload,
  Duration savePickerTimeout = const Duration(seconds: 60),
  Duration saveAdoptionTimeout = const Duration(seconds: 10),
  VeraCryptOpenPickerForTesting? openPicker,
  Duration openPickerTimeout = _veraCryptOpenPickerTimeout,
  Duration openAdoptionTimeout = _veraCryptOpenPickerAdoptionTimeout,
  VeraCryptCreateWorkerForTesting? createWorker,
  VeraCryptOpenSessionWorkerForTesting? openSessionWorker,
  ToolboxVeraCryptWorkspaceManager? workspaceManager,
  NativeCryptoCredentialPrompt? credentialPrompt,
}) => _VeraCryptToolPage(
  admissionControllerForTesting: admissionController,
  savePickerForTesting: savePicker,
  savePathPickerForTesting: savePathPicker,
  localSaveForTesting: localSave,
  fallbackExportDirectoryForTesting: fallbackExportDirectory,
  platformWritesSaveBytesForTesting: platformWritesSaveBytes,
  webDownloadForTesting: webDownload,
  savePickerTimeoutForTesting: savePickerTimeout,
  saveAdoptionTimeoutForTesting: saveAdoptionTimeout,
  openPickerForTesting: openPicker,
  openPickerTimeoutForTesting: openPickerTimeout,
  openAdoptionTimeoutForTesting: openAdoptionTimeout,
  createWorkerForTesting: createWorker,
  openSessionWorkerForTesting: openSessionWorker,
  workspaceManagerForTesting: workspaceManager,
  credentialPromptForTesting: credentialPrompt,
);

mixin _VeraCryptPagePresentationShell<TConfig extends VeraCryptPageConfig>
    on
        VeraCryptPageStateBase<TConfig>,
        VeraCryptManagementPanelBuilder<TConfig> {
  @override
  Widget build(BuildContext context) {
    final blockingBusy =
        veraCryptBusy ||
        veraCryptKeyFileBusy ||
        veraCryptHiddenCreateKeyFileBusy ||
        veraCryptUnlockBusy ||
        veraCryptDataProbeBusy ||
        veraCryptCreateBusy ||
        veraCryptManagementBusy ||
        veraCryptQuickLockBusy;
    return CipherVaultToolPage(
      title: cryptoToolText(context, 'toolbox.crypto.veracrypt.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.veracrypt.subtitle'),
      scrollController: veraCryptPageScrollController,
      floatingActionButton: veraCryptHasUnlockedContainer
          ? FloatingActionButton.extended(
              key: const ValueKey<String>('veracrypt_quick_lock_button'),
              heroTag: 'veracrypt_quick_lock',
              onPressed: veraCryptQuickLockBusy
                  ? null
                  : veraCryptQuickLockAndUnload,
              backgroundColor: Theme.of(context).colorScheme.errorContainer,
              foregroundColor: Theme.of(context).colorScheme.onErrorContainer,
              icon: veraCryptQuickLockBusy
                  ? const SizedBox.square(
                      dimension: 18,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Icon(Icons.lock_outline_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  veraCryptQuickLockBusy
                      ? 'toolbox.crypto.veracrypt.quick_lock.working'
                      : 'toolbox.crypto.veracrypt.quick_lock.button',
                ),
              ),
            )
          : null,
      bodyOverlay: blockingBusy
          ? CryptoBusyBodyOverlay(
              key: const ValueKey<String>('veracrypt_busy_overlay'),
              message:
                  (veraCryptUnlockBusy
                      ? cryptoToolText(
                          context,
                          'toolbox.crypto.veracrypt.unlock_working',
                        )
                      : null) ??
                  (veraCryptCreateBusy ? veraCryptCreateStatus : null) ??
                  veraCryptManagementStatus ??
                  (veraCryptQuickLockBusy
                      ? cryptoToolText(
                          context,
                          'toolbox.crypto.veracrypt.quick_lock.working',
                        )
                      : null) ??
                  cryptoToolText(context, 'toolbox.crypto.common.working'),
              accent: veraCryptAccent,
              onCancel:
                  veraCryptCreateBusy && veraCryptCancelProviderExport == null
                  ? veraCryptCancelCreateWork
                  : veraCryptManagementBusy
                  ? veraCryptCancelActiveFatIoOperation
                  : veraCryptUnlockBusy || veraCryptDataProbeBusy
                  ? veraCryptCancelUnlockWork
                  : null,
            )
          : null,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          SecureMemoryDegradedBanner(
            controller: veraCryptCredential.memoryConsent,
            onRevoke: () {
              veraCryptCredential.memoryConsent.revoke();
              veraCryptInvalidateVeraCryptForSecurityBoundary();
            },
          ),
          VeraCryptSectionTabs(
            selected: veraCryptPageSection,
            enabled: !blockingBusy,
            onChanged: (section) {
              if (section != veraCryptPageSection) {
                veraCryptPrimaryCredentialInput.clear();
                veraCryptHiddenCredentialInput.clear();
                setState(() => veraCryptPageSection = section);
              }
            },
          ),
          const SizedBox(height: 14),
          if (veraCryptError != null) ...<Widget>[
            _veraCryptBuildErrorCard(context),
            const SizedBox(height: 14),
          ],
          switch (veraCryptPageSection) {
            VeraCryptPageSection.manage => _veraCryptBuildManageContent(
              context,
            ),
            VeraCryptPageSection.create => _veraCryptBuildCreateContent(
              context,
            ),
          },
        ],
      ),
    );
  }

  Widget _veraCryptBuildErrorCard(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.cardRadius,
      color: colorScheme.errorContainer.withValues(alpha: 0.62),
      borderColor: colorScheme.error.withValues(alpha: 0.26),
      shadowOpacity: 0,
      child: Text(
        veraCryptError!,
        style: theme.textTheme.bodySmall?.copyWith(
          color: colorScheme.onErrorContainer,
          height: 1.35,
        ),
      ),
    );
  }

  Widget _veraCryptBuildManageContent(BuildContext context) {
    return Column(
      key: const ValueKey<String>('crypto_veracrypt_manage_content'),
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        veraCryptBuildStageCard(context),
        const SizedBox(height: 14),
        _veraCryptBuildContainerSelectionPanel(context),
        const SizedBox(height: 14),
        if (veraCryptResult != null) ...<Widget>[
          veraCryptBuildResultPanel(context, veraCryptResult!),
          const SizedBox(height: 14),
        ],
        veraCryptBuildUnlockPanel(context),
        const SizedBox(height: 14),
        ValueListenableBuilder<int>(
          valueListenable: veraCryptFileManagerRevision,
          builder: (context, _, _) => Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              VeraCryptFsBrowsePanel(
                accent: veraCryptAccent,
                state: this as _VeraCryptToolPageState,
              ),
              const SizedBox(height: 14),
              veraCryptBuildManagementPanel(),
              const SizedBox(height: 14),
              VeraCryptWorkspacePanel(
                accent: veraCryptAccent,
                state: this as _VeraCryptToolPageState,
              ),
            ],
          ),
        ),
        const SizedBox(height: 14),
        if (veraCryptUnlockResult != null) ...<Widget>[
          VeraCryptHeaderUnlockResultPanel(
            result: veraCryptUnlockResult!,
            accent: veraCryptAccent,
          ),
          const SizedBox(height: 14),
        ],
        if (veraCryptDataProbeResult != null) ...<Widget>[
          VeraCryptDataProbeResultPanel(
            result: veraCryptDataProbeResult!,
            accent: veraCryptAccent,
          ),
          const SizedBox(height: 14),
        ],
        const VeraCryptBoundaryPanel(),
      ],
    );
  }

  Widget _veraCryptBuildCreateContent(BuildContext context) {
    return Column(
      key: const ValueKey<String>('crypto_veracrypt_create_content'),
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        veraCryptBuildCreateContainerPanel(context),
        const SizedBox(height: 14),
        const VeraCryptBoundaryPanel(),
      ],
    );
  }

  Widget _veraCryptBuildContainerSelectionPanel(BuildContext context) {
    final theme = Theme.of(context);
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.container_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.container_section_subtitle',
      ),
      children: <Widget>[
        FilledButton.icon(
          key: const ValueKey<String>('crypto_veracrypt_pick_button'),
          onPressed: veraCryptBusy ? null : veraCryptPickContainer,
          icon: veraCryptBusy
              ? const SizedBox.square(
                  dimension: 18,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Icon(Icons.folder_open_rounded),
          label: Text(
            cryptoToolText(context, 'toolbox.crypto.veracrypt.pick_container'),
          ),
        ),
        const SizedBox(height: 10),
        Text(
          veraCryptSelectedFileName == null
              ? cryptoToolText(context, 'toolbox.crypto.veracrypt.no_container')
              : cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.selected_container',
                  params: <String, Object?>{'name': veraCryptSelectedFileName},
                ),
          style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
        ),
      ],
    );
  }

  @override
  Widget veraCryptBuildStageCard(BuildContext context) {
    final theme = Theme.of(context);
    final colorScheme = theme.colorScheme;
    final summary = veraCryptUnlockSummary;
    final readinessLabel = veraCryptResult == null
        ? cryptoToolText(context, 'toolbox.crypto.veracrypt.status_waiting')
        : veraCryptReadinessText(context, veraCryptResult!.readiness);
    final materialLabel = veraCryptMaterialStatusText(context, summary);
    final materialStatusColor = veraCryptMaterialStatusColor(context, summary);
    final nextAction = veraCryptNextActionText(context, summary);
    return ToolboxSurfaceCard(
      radius: ToolboxUiTokens.sectionPanelRadius,
      color: colorScheme.surfaceContainerLowest,
      borderColor: veraCryptAccent.withValues(alpha: 0.22),
      shadowColor: veraCryptAccent,
      shadowOpacity: 0.06,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Container(
                width: 46,
                height: 46,
                decoration: BoxDecoration(
                  color: veraCryptAccent.withValues(alpha: 0.14),
                  borderRadius: BorderRadius.circular(16),
                  border: Border.all(
                    color: veraCryptAccent.withValues(alpha: 0.22),
                  ),
                ),
                child: Icon(Icons.lock_open_rounded, color: veraCryptAccent),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: <Widget>[
                    Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.veracrypt.stage_title',
                      ),
                      style: theme.textTheme.titleMedium?.copyWith(
                        fontWeight: FontWeight.w800,
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      cryptoToolText(
                        context,
                        'toolbox.crypto.veracrypt.stage_subtitle',
                      ),
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: colorScheme.onSurfaceVariant,
                        height: 1.35,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              ToolboxInfoPill(
                text: readinessLabel,
                accent: veraCryptAccent,
                backgroundColor: veraCryptAccent.withValues(alpha: 0.08),
              ),
              if (veraCryptResult != null)
                ToolboxInfoPill(
                  text: veraCryptContainerKindText(
                    context,
                    veraCryptResult!.containerKind,
                  ),
                  accent: veraCryptAccent,
                  backgroundColor: veraCryptAccent.withValues(alpha: 0.08),
                ),
              ToolboxInfoPill(
                text: materialLabel,
                accent: materialStatusColor,
                backgroundColor: materialStatusColor.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.mobile_first',
                ),
                accent: veraCryptAccent,
                backgroundColor: veraCryptAccent.withValues(alpha: 0.08),
              ),
              ToolboxInfoPill(
                text: cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.app_writeback',
                ),
                accent: veraCryptAccent,
                backgroundColor: veraCryptAccent.withValues(alpha: 0.08),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Container(
            width: double.infinity,
            padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 11),
            decoration: BoxDecoration(
              color: veraCryptAccent.withValues(alpha: 0.07),
              borderRadius: BorderRadius.circular(16),
              border: Border.all(
                color: veraCryptAccent.withValues(alpha: 0.16),
              ),
            ),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Icon(Icons.next_plan_rounded, color: veraCryptAccent, size: 19),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    nextAction,
                    style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
                  ),
                ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

mixin _VeraCryptPagePresentationPanels<TConfig extends VeraCryptPageConfig>
    on
        VeraCryptPageStateBase<TConfig>,
        VeraCryptPageCreateDestinationFields<TConfig>,
        VeraCryptPageCredentialFields<TConfig> {
  @override
  Widget veraCryptBuildUnlockPanel(BuildContext context) {
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.veracrypt.unlock_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.unlock_section_subtitle',
      ),
      children: <Widget>[
        _veraCryptBuildUnlockDetails(context),
        const SizedBox(height: 12),
        ...veraCryptBuildCredentialFields(context, forCreate: false),
        const SizedBox(height: 12),
        ...veraCryptBuildUnlockActionChildren(context, veraCryptUnlockSummary),
      ],
    );
  }

  Widget _veraCryptBuildUnlockDetails(BuildContext context) {
    final theme = Theme.of(context);
    final accent = veraCryptAccent;
    final border = BorderSide(color: accent.withValues(alpha: 0.28));
    return Theme(
      data: theme.copyWith(dividerColor: Colors.transparent),
      child: Material(
        color: Colors.transparent,
        child: ExpansionTile(
          key: const ValueKey<String>('crypto_veracrypt_unlock_details'),
          initiallyExpanded: false,
          maintainState: true,
          tilePadding: const EdgeInsets.symmetric(horizontal: 12, vertical: 2),
          childrenPadding: const EdgeInsets.fromLTRB(12, 4, 12, 12),
          leading: Icon(Icons.info_outline_rounded, color: accent),
          iconColor: accent,
          collapsedIconColor: accent,
          backgroundColor: accent.withValues(alpha: 0.075),
          collapsedBackgroundColor: accent.withValues(alpha: 0.04),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(8),
            side: border,
          ),
          collapsedShape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(8),
            side: border,
          ),
          title: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.unlock_section_details_title',
            ),
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w700,
            ),
          ),
          children: <Widget>[
            Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.unlock_section_details',
              ),
              style: theme.textTheme.bodySmall?.copyWith(height: 1.4),
            ),
          ],
        ),
      ),
    );
  }

  @override
  Widget veraCryptBuildCreateContainerPanel(BuildContext context) {
    final theme = Theme.of(context);
    final destination = veraCryptCreateDestination;
    final normalizedFileName = veraCryptNormalizedCreateFileName;
    final destinationReady =
        destination != null &&
        normalizedFileName != null &&
        destination.fileName == normalizedFileName;
    final hiddenReady =
        !veraCryptCreateHiddenVolume ||
        int.tryParse(veraCryptHiddenCreateSizeController.text) != null;
    final canCreate =
        !veraCryptCreateBusy &&
        destinationReady &&
        int.tryParse(veraCryptCreateSizeController.text) != null &&
        hiddenReady;
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.veracrypt.create.section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.create.section_subtitle',
      ),
      children: <Widget>[
        ...veraCryptBuildCredentialFields(context, forCreate: true),
        const SizedBox(height: 12),
        veraCryptBuildCreateKdfField(context),
        const SizedBox(height: 12),
        veraCryptBuildCreateCipherField(context),
        const SizedBox(height: 12),
        _veraCryptBuildCreateCapacityFields(context),
        const SizedBox(height: 12),
        veraCryptBuildHiddenVolumeSection(context),
        const SizedBox(height: 12),
        ...veraCryptBuildCreateDestinationFields(context),
        const SizedBox(height: 12),
        veraCryptBuildCreateActions(context, canCreate: canCreate),
        const SizedBox(height: 10),
        Text(
          veraCryptCreateSourceSummary(context, veraCryptCreateSources),
          style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
        ),
        if (veraCryptCreateStatus != null) ...<Widget>[
          const SizedBox(height: 10),
          Text(
            veraCryptCreateStatus!,
            style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
          ),
        ],
        if (veraCryptCreateProgress case final progress?
            when veraCryptCreateBusy) ...<Widget>[
          const SizedBox(height: 10),
          LinearProgressIndicator(value: progress.fraction),
          const SizedBox(height: 6),
          Text(
            '${(progress.fraction * 100).toStringAsFixed(1)}% · '
            '${progress.stage.name}',
            style: theme.textTheme.bodySmall,
          ),
        ],
      ],
    );
  }

  Widget _veraCryptBuildCreateCapacityFields(BuildContext context) {
    return buildVeraCryptCreateCapacityFields(
      context: context,
      sizeController: veraCryptCreateSizeController,
      sizeUnit: veraCryptCreateSizeUnit,
      format: veraCryptCreateFormat,
      busy: veraCryptCreateBusy,
      quickFormatEnabled: !veraCryptCreateHiddenVolume,
      onSizeUnitChanged: (value) =>
          setState(() => veraCryptCreateSizeUnit = value),
      onFormatChanged: (value) => setState(() => veraCryptCreateFormat = value),
    );
  }
}

mixin _VeraCryptPagePresentationActions<TConfig extends VeraCryptPageConfig>
    on VeraCryptPageStateBase<TConfig> {
  @override
  List<Widget> veraCryptBuildUnlockActionChildren(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    final theme = Theme.of(context);
    final keyFile = summary.keyFile;
    final canAttempt = veraCryptCanAttemptHeaderUnlock(summary);
    return <Widget>[
      _veraCryptBuildMaterialPills(context, summary),
      if (keyFile != null) ..._veraCryptBuildKeyFileMetrics(context, keyFile),
      ..._veraCryptBuildKdfSummary(context, theme, summary),
      ..._veraCryptBuildMaterialNotes(context, theme, summary),
      ..._veraCryptBuildUnlockButtons(
        context,
        theme,
        summary,
        canAttempt: canAttempt,
      ),
    ];
  }

  Widget _veraCryptBuildMaterialPills(
    BuildContext context,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    final statusColor = veraCryptMaterialStatusColor(context, summary);
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        ToolboxInfoPill(
          text: veraCryptMaterialStatusText(context, summary),
          accent: statusColor,
          backgroundColor: statusColor.withValues(alpha: 0.08),
        ),
        ToolboxInfoPill(
          text: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.header_unlock_button_note',
          ),
          accent: veraCryptAccent,
          backgroundColor: veraCryptAccent.withValues(alpha: 0.08),
        ),
        ToolboxInfoPill(
          text: veraCryptPimStatusText(context, summary.pimStatus),
          accent: statusColor,
          backgroundColor: statusColor.withValues(alpha: 0.08),
        ),
        ToolboxInfoPill(
          text: veraCryptKeyFileStatusText(context, summary),
          accent: veraCryptAccent,
          backgroundColor: veraCryptAccent.withValues(alpha: 0.08),
        ),
      ],
    );
  }

  List<Widget> _veraCryptBuildKeyFileMetrics(
    BuildContext context,
    ToolboxVeraCryptKeyFileInspectionResult keyFile,
  ) {
    return <Widget>[
      const SizedBox(height: 14),
      buildVeraCryptMetricRow(
        label: cryptoToolText(context, 'toolbox.crypto.veracrypt.keyfile_size'),
        value: veraCryptFormatBytes(keyFile.fileSize),
      ),
      buildVeraCryptMetricRow(
        label: cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.keyfile_sample',
        ),
        value: cryptoToolText(
          context,
          keyFile.isTruncated
              ? 'toolbox.crypto.veracrypt.keyfile_sample_truncated'
              : 'toolbox.crypto.veracrypt.keyfile_sample_complete',
          params: <String, Object?>{
            'bytes': keyFile.bytesHashed,
            'limit': keyFile.maxBytesHashed,
          },
        ),
      ),
      buildVeraCryptMetricRow(
        label: cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.keyfile_fingerprint',
        ),
        value: keyFile.sha256Preview.isEmpty
            ? cryptoToolText(context, 'toolbox.crypto.veracrypt.none')
            : keyFile.sha256Preview,
      ),
    ];
  }

  List<Widget> _veraCryptBuildKdfSummary(
    BuildContext context,
    ThemeData theme,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    return <Widget>[
      const SizedBox(height: 12),
      Text(
        cryptoToolText(context, 'toolbox.crypto.veracrypt.kdf_candidates'),
        style: theme.textTheme.labelLarge,
      ),
      const SizedBox(height: 8),
      Wrap(
        spacing: 8,
        runSpacing: 8,
        children: summary.candidateKdfLabelKeys
            .map(
              (key) => ToolboxInfoPill(
                text: cryptoToolText(context, key),
                accent: veraCryptAccent,
                backgroundColor: veraCryptAccent.withValues(alpha: 0.08),
              ),
            )
            .toList(growable: false),
      ),
    ];
  }

  List<Widget> _veraCryptBuildMaterialNotes(
    BuildContext context,
    ThemeData theme,
    ToolboxVeraCryptUnlockMaterialSummary summary,
  ) {
    return <Widget>[
      const SizedBox(height: 12),
      ...summary.notes.map(
        (key) => Padding(
          padding: const EdgeInsets.only(bottom: 7),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              Icon(
                key == 'toolbox.crypto.veracrypt.note.pim_invalid'
                    ? Icons.error_outline_rounded
                    : Icons.check_circle_outline_rounded,
                color: key == 'toolbox.crypto.veracrypt.note.pim_invalid'
                    ? theme.colorScheme.error
                    : theme.colorScheme.onSurfaceVariant,
                size: 18,
              ),
              const SizedBox(width: 8),
              Expanded(
                child: Text(
                  cryptoToolText(context, key),
                  style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
                ),
              ),
            ],
          ),
        ),
      ),
    ];
  }

  List<Widget> _veraCryptBuildUnlockButtons(
    BuildContext context,
    ThemeData theme,
    ToolboxVeraCryptUnlockMaterialSummary summary, {
    required bool canAttempt,
  }) {
    return <Widget>[
      const SizedBox(height: 10),
      FilledButton.icon(
        key: const ValueKey<String>('crypto_veracrypt_unlock_header_button'),
        onPressed: canAttempt ? veraCryptAttemptHeaderUnlock : null,
        icon: veraCryptUnlockBusy
            ? const SizedBox.square(
                dimension: 18,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            : const Icon(Icons.lock_open_rounded),
        label: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.header_unlock_button',
          ),
        ),
      ),
      const SizedBox(height: 8),
      OutlinedButton.icon(
        key: const ValueKey<String>('crypto_veracrypt_data_probe_button'),
        onPressed: veraCryptCanProbeDataArea(summary)
            ? veraCryptAttemptDataProbe
            : null,
        icon: veraCryptDataProbeBusy
            ? const SizedBox.square(
                dimension: 18,
                child: CircularProgressIndicator(strokeWidth: 2),
              )
            : const Icon(Icons.storage_rounded),
        label: Text(
          cryptoToolText(context, 'toolbox.crypto.veracrypt.data_probe_button'),
        ),
      ),
      const SizedBox(height: 8),
      Text(
        cryptoToolText(
          context,
          veraCryptUnlockResult?.success == true
              ? 'toolbox.crypto.veracrypt.data_probe_button_note'
              : 'toolbox.crypto.veracrypt.header_unlock_button_note',
        ),
        style: theme.textTheme.bodySmall?.copyWith(
          color: theme.colorScheme.onSurfaceVariant,
          height: 1.35,
        ),
      ),
    ];
  }

  @override
  Widget veraCryptBuildResultPanel(
    BuildContext context,
    ToolboxVeraCryptInspectionResult result,
  ) {
    final theme = Theme.of(context);
    return CryptoToolSettingsPanel(
      title: cryptoToolText(context, 'toolbox.crypto.veracrypt.result_section'),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.veracrypt.result_section_subtitle',
      ),
      children: <Widget>[
        buildVeraCryptMetricRow(
          label: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.container_kind',
          ),
          value: veraCryptContainerKindText(context, result.containerKind),
        ),
        buildVeraCryptMetricRow(
          label: cryptoToolText(context, 'toolbox.crypto.veracrypt.file_size'),
          value: veraCryptFormatBytes(result.fileSize),
        ),
        buildVeraCryptMetricRow(
          label: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.layout_floor',
          ),
          value: veraCryptFormatBytes(result.minContainerBytes),
        ),
        const SizedBox(height: 8),
        Text(
          cryptoToolText(context, 'toolbox.crypto.veracrypt.header_windows'),
          style: theme.textTheme.labelLarge,
        ),
        const SizedBox(height: 8),
        ...result.headerWindows.map(
          (window) => buildVeraCryptMetricRow(
            label: cryptoToolText(context, window.kind.labelKey),
            value: veraCryptHeaderWindowStatusText(context, window),
          ),
        ),
        buildVeraCryptMetricRow(
          label: cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.sha256_preview',
          ),
          value: result.sha256Preview.isEmpty
              ? cryptoToolText(context, 'toolbox.crypto.veracrypt.none')
              : result.sha256Preview,
        ),
        const SizedBox(height: 12),
        Text(
          cryptoToolText(context, 'toolbox.crypto.veracrypt.inspection_notes'),
          style: theme.textTheme.labelLarge,
        ),
        const SizedBox(height: 8),
        ...result.notes.map(
          (key) => Padding(
            padding: const EdgeInsets.only(bottom: 7),
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                const Icon(Icons.info_outline_rounded, size: 18),
                const SizedBox(width: 8),
                Expanded(
                  child: Text(
                    cryptoToolText(context, key),
                    style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class _VeraCryptToolPage extends VeraCryptPageConfig {
  const _VeraCryptToolPage({
    super.admissionControllerForTesting,
    super.savePickerForTesting,
    super.savePathPickerForTesting,
    super.localSaveForTesting,
    super.fallbackExportDirectoryForTesting,
    super.platformWritesSaveBytesForTesting,
    super.webDownloadForTesting,
    super.savePickerTimeoutForTesting,
    super.saveAdoptionTimeoutForTesting,
    super.openPickerForTesting,
    super.openPickerTimeoutForTesting,
    super.openAdoptionTimeoutForTesting,
    super.createWorkerForTesting,
    super.openSessionWorkerForTesting,
    super.workspaceManagerForTesting,
    super.credentialPromptForTesting,
  });
  @override
  State<_VeraCryptToolPage> createState() => _VeraCryptToolPageState();
}

class _VeraCryptToolPageState extends VeraCryptPageStateBase<_VeraCryptToolPage>
    with
        VeraCryptHiddenWritePrompt<_VeraCryptToolPage>,
        VeraCryptPageSensitiveResources<_VeraCryptToolPage>,
        VeraCryptPageLifecycle<_VeraCryptToolPage>,
        VeraCryptPageSensitiveLifecycle<_VeraCryptToolPage>,
        VeraCryptManagementPanelBuilder<_VeraCryptToolPage>,
        _VeraCryptPagePresentationShell<_VeraCryptToolPage>,
        VeraCryptPageCreateDestinationFields<_VeraCryptToolPage>,
        VeraCryptPageCredentialFields<_VeraCryptToolPage>,
        _VeraCryptPagePresentationPanels<_VeraCryptToolPage>,
        _VeraCryptPagePresentationActions<_VeraCryptToolPage>,
        VeraCryptPageSelection<_VeraCryptToolPage>,
        VeraCryptPageCreateDestination<_VeraCryptToolPage>,
        VeraCryptPageStreamingCreation<_VeraCryptToolPage>,
        VeraCryptPageCreationExecution<_VeraCryptToolPage>,
        VeraCryptPageCreationPreparation<_VeraCryptToolPage>,
        VeraCryptPageCreation<_VeraCryptToolPage>,
        VeraCryptPageKeyFile<_VeraCryptToolPage>,
        VeraCryptPageUnlock<_VeraCryptToolPage>,
        VeraCryptPageFilesystem<_VeraCryptToolPage>,
        VeraCryptPageManagementState<_VeraCryptToolPage>,
        VeraCryptPageManagementExecution<_VeraCryptToolPage>,
        VeraCryptPageManagement<_VeraCryptToolPage>,
        VeraCryptPageExport<_VeraCryptToolPage>,
        VeraCryptPageWorkspacePolicy<_VeraCryptToolPage>,
        VeraCryptPageWorkspace<_VeraCryptToolPage>,
        VeraCryptPageExternalEdit<_VeraCryptToolPage>,
        VeraCryptPageQuickLock<_VeraCryptToolPage>,
        VeraCryptPageStatus<_VeraCryptToolPage> {
  @override
  ToolboxSecurityWorkAdmissionController get veraCryptAdmissionController =>
      widget.admissionControllerForTesting ??
      toolboxSecurityWorkAdmissionController;
}
