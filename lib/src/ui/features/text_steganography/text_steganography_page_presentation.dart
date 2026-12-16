import 'dart:io' show Platform;

import 'text_steganography_page_base.dart';
import 'text_steganography_page_copy.dart';
import 'text_steganography_page_dependencies.dart';
import '../../../features/secure_communication/application/secure_communication_exchange.dart';
import '../../shared/communication_exchange_return.dart';
import 'text_steganography_dense_entry.dart';

const Color _textSteganographyAccent = Color(0xFF2F6F62);

mixin TextSteganographyPagePresentation<
  TConfig extends TextSteganographyPageConfig
>
    on TextSteganographyPageStateBase<TConfig> {
  @override
  Widget build(BuildContext context) {
    final state = textSteganographyState;
    final overlay = state.isBusy || textSteganographySaveBusy
        ? _TextSteganographyBusyOverlay(
            message: textSteganographySaveBusy
                ? cryptoToolText(
                    context,
                    'toolbox.crypto.text_stego.status.saving',
                  )
                : textSteganographyStateText(context, state),
            progress: textSteganographySaveBusy ? null : state.progress,
            onCancel:
                state.isBusy &&
                    state.stage != TextSteganographyWorkflowStage.cancelling &&
                    state.jobPhase != TextSteganographyJobPhase.committing
                ? textSteganographyCancel
                : null,
          )
        : null;
    return CipherVaultToolPage(
      clearOnRetainedBlur: textSteganographyClearForBoundary,
      title: cryptoToolText(context, 'toolbox.crypto.text_stego.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.text_stego.subtitle'),
      showPageHeader: widget.showPageHeader,
      bodyOverlay: overlay,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          if (widget.initialPublicIdentity == null &&
              widget.onExchangeReturn == null) ...[
            TextSteganographyDenseEntry(enabled: !textSteganographyUiBusy),
            const SizedBox(height: 18),
          ],
          _buildStatus(context),
          if (widget.initialPublicIdentity != null) ...[
            const SizedBox(height: 12),
            Text(
              Localizations.localeOf(context).languageCode == 'zh'
                  ? '已载入通信公钥（91 字节）。导入载体后即可隐藏。'
                  : 'Communication public keys loaded (91 bytes). Import carriers to encode.',
              key: const ValueKey('text_steganography_public_identity_loaded'),
            ),
          ],
          const SizedBox(height: 18),
          textSteganographyBuildWorkflow(context),
          const SizedBox(height: 18),
          textSteganographyBuildCarrierImport(context),
          const SizedBox(height: 18),
          textSteganographyBuildActions(context),
          const SizedBox(height: 18),
          textSteganographyBuildEvidence(context),
        ],
      ),
    );
  }

  Widget _buildStatus(BuildContext context) {
    final state = textSteganographyState;
    final issue = textSteganographyIssue;
    final isError = issue != null || state.failure != null;
    final message = issue == null
        ? textSteganographyStateText(context, state)
        : textSteganographyUiIssueText(context, issue);
    final savedName = textSteganographySavedName;
    return Semantics(
      key: const ValueKey<String>('text_steganography_status'),
      container: true,
      liveRegion: true,
      label: message,
      child: Container(
        width: double.infinity,
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          color:
              (isError
                      ? Theme.of(context).colorScheme.error
                      : _textSteganographyAccent)
                  .withValues(alpha: 0.09),
          borderRadius: BorderRadius.circular(8),
          border: Border.all(
            color:
                (isError
                        ? Theme.of(context).colorScheme.error
                        : _textSteganographyAccent)
                    .withValues(alpha: 0.28),
          ),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(message, softWrap: true),
            if (savedName != null) ...<Widget>[
              const SizedBox(height: 6),
              Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.text_stego.status.saved',
                  params: <String, Object?>{'name': savedName},
                ),
                softWrap: true,
                style: Theme.of(context).textTheme.bodySmall,
              ),
              if (!kIsWeb &&
                  (Platform.isAndroid || Platform.isIOS) &&
                  widget.outputWriterForTesting == null)
                Text(cryptoToolText(context, 'toolbox.crypto.outputs.locate')),
            ],
          ],
        ),
      ),
    );
  }

  @override
  Widget textSteganographyBuildWorkflow(BuildContext context) {
    final state = textSteganographyState;
    return _TextSteganographySection(
      title: cryptoToolText(
        context,
        'toolbox.crypto.text_stego.workflow.title',
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _buildProfileSelector(context, state),
          const SizedBox(height: 16),
          Text(
            cryptoToolText(context, 'toolbox.crypto.text_stego.mode.label'),
            style: Theme.of(context).textTheme.labelLarge,
          ),
          const SizedBox(height: 8),
          _AdaptiveChoice<TextSteganographyMode>(
            key: const ValueKey<String>('text_steganography_mode'),
            value: state.mode,
            enabled: !textSteganographyUiBusy,
            choices: <_Choice<TextSteganographyMode>>[
              _Choice<TextSteganographyMode>(
                value: TextSteganographyMode.encode,
                icon: Icons.edit_note_rounded,
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.text_stego.mode.encode',
                ),
              ),
              _Choice<TextSteganographyMode>(
                value: TextSteganographyMode.decode,
                icon: Icons.mark_unread_chat_alt_rounded,
                label: cryptoToolText(
                  context,
                  'toolbox.crypto.text_stego.mode.decode',
                ),
              ),
            ],
            onChanged: textSteganographySetMode,
          ),
          const SizedBox(height: 16),
          if (state.mode == TextSteganographyMode.encode)
            _buildBucketSelector(context, state)
          else
            _buildTextSteganographyDecodeBucketFact(context, state),
        ],
      ),
    );
  }

  Widget _buildProfileSelector(
    BuildContext context,
    TextSteganographyPublicState state,
  ) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, 'toolbox.crypto.text_stego.profile.label'),
          style: Theme.of(context).textTheme.labelLarge,
        ),
        const SizedBox(height: 8),
        _AdaptiveChoice<TextSteganographyProfileId>(
          key: const ValueKey<String>('text_steganography_profile'),
          value: state.profile,
          enabled: !textSteganographyUiBusy,
          choices: <_Choice<TextSteganographyProfileId>>[
            _Choice<TextSteganographyProfileId>(
              value: TextSteganographyProfileId.chineseLongform,
              icon: Icons.menu_book_rounded,
              label: cryptoToolText(
                context,
                'toolbox.crypto.text_stego.profile.longform',
              ),
            ),
            _Choice<TextSteganographyProfileId>(
              value: TextSteganographyProfileId.chineseLongformCvc1,
              icon: Icons.speed_rounded,
              label: cryptoToolText(
                context,
                'toolbox.crypto.text_stego.profile.longform_cvc1',
              ),
            ),
            _Choice<TextSteganographyProfileId>(
              value: TextSteganographyProfileId.technicalStatus,
              icon: Icons.developer_mode_rounded,
              label: cryptoToolText(
                context,
                'toolbox.crypto.text_stego.profile.technical',
              ),
            ),
          ],
          onChanged: textSteganographySetProfile,
        ),
        const SizedBox(height: 8),
        Text(
          cryptoToolText(context, switch (state.profile) {
            TextSteganographyProfileId.chineseLongform =>
              'toolbox.crypto.text_stego.profile.longform_detail',
            TextSteganographyProfileId.chineseLongformCvc1 =>
              'toolbox.crypto.text_stego.profile.longform_cvc1_detail',
            TextSteganographyProfileId.technicalStatus =>
              'toolbox.crypto.text_stego.profile.technical_detail',
          }),
          softWrap: true,
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }

  Widget _buildBucketSelector(
    BuildContext context,
    TextSteganographyPublicState state,
  ) {
    final bucket = state.bucket;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, 'toolbox.crypto.text_stego.bucket.label'),
          style: Theme.of(context).textTheme.labelLarge,
        ),
        const SizedBox(height: 8),
        _AdaptiveChoice<TextSteganographyBucket>(
          key: const ValueKey<String>('text_steganography_bucket'),
          value: bucket,
          enabled: !textSteganographyUiBusy,
          choices: TextSteganographyBucket.values
              .where(
                (value) =>
                    widget.initialPublicIdentity == null ||
                    value == TextSteganographyBucket.large,
              )
              .map(
                (value) => _Choice<TextSteganographyBucket>(
                  value: value,
                  icon: Icons.inventory_2_outlined,
                  label: '${state.profile.maximumPayload(value)} B',
                ),
              )
              .toList(growable: false),
          onChanged: textSteganographySetBucket,
        ),
        const SizedBox(height: 10),
        Text(
          cryptoToolText(
            context,
            'toolbox.crypto.text_stego.bucket.detail',
            params: <String, Object?>{
              'name': cryptoToolText(
                context,
                textSteganographyBucketLabelKey(bucket),
              ),
              'bytes': state.profile.maximumPayload(bucket),
              'carriers': state.profile.minimumCarriers(bucket),
            },
          ),
          softWrap: true,
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }
}

mixin TextSteganographyCarrierPresentation<
  TConfig extends TextSteganographyPageConfig
>
    on TextSteganographyPageStateBase<TConfig> {
  @override
  Widget textSteganographyBuildCarrierImport(BuildContext context) {
    final state = textSteganographyState;
    return _TextSteganographySection(
      title: cryptoToolText(context, 'toolbox.crypto.text_stego.carrier.title'),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _buildCarrierInputMode(context),
          const SizedBox(height: 12),
          _buildCarrierBudget(context),
          const SizedBox(height: 12),
          _buildCarrierSourceInput(context, state),
          const SizedBox(height: 12),
          _buildCarrierFacts(context, state),
          if (state.carrierAdjustments.changed) ...<Widget>[
            const SizedBox(height: 10),
            _buildCarrierAdjustments(context, state.carrierAdjustments),
          ],
          const SizedBox(height: 10),
          _buildCarrierFormatGuidance(context),
        ],
      ),
    );
  }

  Widget _buildCarrierBudget(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(context, 'toolbox.crypto.text_stego.carrier.budget'),
          style: Theme.of(context).textTheme.labelLarge,
        ),
        const SizedBox(height: 8),
        _AdaptiveChoice<TextSteganographyCarrierPoolBudget>(
          key: const ValueKey<String>('text_steganography_carrier_budget'),
          value: textSteganographyPoolBudget,
          enabled: !textSteganographyUiBusy,
          choices: TextSteganographyCarrierPoolBudget.values
              .map(
                (budget) => _Choice<TextSteganographyCarrierPoolBudget>(
                  value: budget,
                  icon: Icons.data_usage_rounded,
                  label: budget.displayName,
                ),
              )
              .toList(growable: false),
          onChanged: textSteganographySetPoolBudget,
        ),
        const SizedBox(height: 6),
        Text(
          cryptoToolText(
            context,
            'toolbox.crypto.text_stego.carrier.budget_detail',
            params: <String, Object?>{
              'bytes': formatCryptoBytes(
                textSteganographyPoolBudget.maximumSourceBytes,
              ),
              'entries': textSteganographyPoolBudget.maximumEntries,
            },
          ),
          softWrap: true,
          style: Theme.of(context).textTheme.bodySmall,
        ),
      ],
    );
  }

  Widget _buildCarrierInputMode(BuildContext context) {
    return _AdaptiveChoice<TextSteganographyCarrierInputMode>(
      key: const ValueKey<String>('text_steganography_carrier_input_mode'),
      value: textSteganographyCarrierInputMode,
      enabled: !textSteganographyUiBusy,
      choices: <_Choice<TextSteganographyCarrierInputMode>>[
        _Choice<TextSteganographyCarrierInputMode>(
          value: TextSteganographyCarrierInputMode.file,
          icon: Icons.description_outlined,
          label: cryptoToolText(
            context,
            'toolbox.crypto.text_stego.carrier.input_file',
          ),
        ),
        _Choice<TextSteganographyCarrierInputMode>(
          value: TextSteganographyCarrierInputMode.text,
          icon: Icons.notes_rounded,
          label: cryptoToolText(
            context,
            'toolbox.crypto.text_stego.carrier.input_text',
          ),
        ),
      ],
      onChanged: textSteganographySetCarrierInputMode,
    );
  }

  Widget _buildCarrierSourceInput(
    BuildContext context,
    TextSteganographyPublicState state,
  ) {
    if (textSteganographyCarrierInputMode ==
        TextSteganographyCarrierInputMode.text) {
      return _buildCarrierTextInput(context);
    }
    final buttonText = cryptoToolText(
      context,
      state.hasCarriers
          ? 'toolbox.crypto.text_stego.carrier.replace'
          : 'toolbox.crypto.text_stego.carrier.pick',
    );
    return Wrap(
      spacing: 8,
      runSpacing: 8,
      children: <Widget>[
        FilledButton.tonalIcon(
          key: const ValueKey<String>('text_steganography_pick_carriers'),
          onPressed: textSteganographyUiBusy
              ? null
              : textSteganographyPickCarriers,
          icon: const Icon(Icons.file_open_rounded),
          label: Text(buttonText),
        ),
        _buildClearCarriersButton(context, state),
      ],
    );
  }

  Widget _buildCarrierTextInput(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        TextField(
          key: const ValueKey<String>('text_steganography_carrier_text'),
          controller: textSteganographyCarrierTextController,
          enabled: !textSteganographyUiBusy,
          minLines: 6,
          maxLines: 12,
          keyboardType: TextInputType.multiline,
          textInputAction: TextInputAction.newline,
          autocorrect: false,
          enableSuggestions: false,
          smartDashesType: SmartDashesType.disabled,
          smartQuotesType: SmartQuotesType.disabled,
          decoration: InputDecoration(
            alignLabelWithHint: true,
            border: const OutlineInputBorder(),
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.carrier.text_label',
            ),
            hintText: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.carrier.text_hint',
            ),
          ),
        ),
        const SizedBox(height: 10),
        ValueListenableBuilder<TextEditingValue>(
          valueListenable: textSteganographyCarrierTextController,
          builder: (context, value, _) => Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              FilledButton.tonalIcon(
                key: const ValueKey<String>(
                  'text_steganography_apply_carrier_text',
                ),
                onPressed: textSteganographyUiBusy || value.text.isEmpty
                    ? null
                    : textSteganographyImportCarrierText,
                icon: const Icon(Icons.auto_fix_high_rounded),
                label: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.text_stego.carrier.text_apply',
                  ),
                ),
              ),
              _buildClearCarriersButton(context, textSteganographyState),
            ],
          ),
        ),
      ],
    );
  }

  Widget _buildClearCarriersButton(
    BuildContext context,
    TextSteganographyPublicState state,
  ) {
    return IconButton.filledTonal(
      key: const ValueKey<String>('text_steganography_clear_carriers'),
      tooltip: cryptoToolText(context, 'toolbox.crypto.common.clear'),
      onPressed: textSteganographyUiBusy || !state.hasCarriers
          ? null
          : textSteganographyClearCarriers,
      icon: const Icon(Icons.close_rounded),
    );
  }

  Widget _buildCarrierAdjustments(
    BuildContext context,
    TextSteganographyCarrierAdjustments adjustments,
  ) {
    return Semantics(
      key: const ValueKey<String>('text_steganography_carrier_adjustments'),
      liveRegion: true,
      child: _EvidenceNotice(
        icon: Icons.auto_fix_high_rounded,
        text: cryptoToolText(
          context,
          'toolbox.crypto.text_stego.carrier.adjustments',
          params: <String, Object?>{
            'bom': adjustments.bomRemoved ? 1 : 0,
            'blank': adjustments.blankLinesRemoved,
            'trimmed': adjustments.boundaryWhitespaceTrimmedLines,
            'nfc': adjustments.nfcNormalizedLines,
            'endings': adjustments.normalizedLineEndings,
          },
        ),
      ),
    );
  }

  Widget _buildCarrierFormatGuidance(BuildContext context) {
    final textMode =
        textSteganographyCarrierInputMode ==
        TextSteganographyCarrierInputMode.text;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          cryptoToolText(
            context,
            textMode
                ? 'toolbox.crypto.text_stego.carrier.text_format_v1'
                : 'toolbox.crypto.text_stego.carrier.format_v1',
            params: <String, Object?>{
              'sourceBytes': formatCryptoBytes(
                textSteganographyPoolBudget.maximumSourceBytes,
              ),
              'entries': textSteganographyPoolBudget.maximumEntries,
              'entryBytes': TextSteganographyProfile.maximumCarrierUtf8Bytes,
            },
          ),
          softWrap: true,
          style: Theme.of(context).textTheme.bodySmall
              ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
        ),
        const SizedBox(height: 6),
        Text(
          cryptoToolText(
            context,
            textSteganographyState.profile.nativeId ==
                    TextSteganographyProfileId.chineseLongform.nativeId
                ? 'toolbox.crypto.text_stego.carrier.longform_profile'
                : 'toolbox.crypto.text_stego.carrier.technical_profile',
          ),
          softWrap: true,
          style: Theme.of(context).textTheme.bodySmall
              ?.copyWith(color: Theme.of(context).colorScheme.onSurfaceVariant),
        ),
      ],
    );
  }

  Widget _buildCarrierFacts(
    BuildContext context,
    TextSteganographyPublicState state,
  ) {
    if (!state.hasCarriers) {
      return Text(
        cryptoToolText(context, 'toolbox.crypto.text_stego.carrier.none'),
      );
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Text(
          state.sourceName ?? '',
          maxLines: 2,
          overflow: TextOverflow.ellipsis,
          style: Theme.of(context).textTheme.titleSmall,
        ),
        const SizedBox(height: 8),
        Wrap(
          spacing: 8,
          runSpacing: 8,
          children: <Widget>[
            _Metric(
              label: cryptoToolText(
                context,
                'toolbox.crypto.text_stego.carrier.entries',
              ),
              value: '${state.carrierCount}',
            ),
            _Metric(
              label: cryptoToolText(
                context,
                'toolbox.crypto.text_stego.carrier.source_size',
              ),
              value: formatCryptoBytes(state.sourceBytes),
            ),
            _Metric(
              label: cryptoToolText(
                context,
                state.profile.transportFormat ==
                        TextSteganographyTransportFormat.cvc1
                    ? state.stage == TextSteganographyWorkflowStage.succeeded
                          ? 'toolbox.crypto.text_stego.carrier.cvc1_used'
                          : 'toolbox.crypto.text_stego.carrier.cvc1_required'
                    : 'toolbox.crypto.text_stego.carrier.required',
              ),
              value: '${state.requiredCarriers}',
            ),
            _Metric(
              label: cryptoToolText(
                context,
                'toolbox.crypto.text_stego.carrier.admitted',
              ),
              value: '${state.admittedCarrierCount}',
            ),
            _Metric(
              label: cryptoToolText(
                context,
                'toolbox.crypto.text_stego.carrier.passthrough',
              ),
              value: '${state.passthroughCarrierCount}',
            ),
          ],
        ),
        if (state.passthroughCarrierCount > 0) ...<Widget>[
          const SizedBox(height: 8),
          _EvidenceNotice(
            icon: Icons.tune_rounded,
            text: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.carrier.adaptive_notice',
            ),
          ),
        ],
      ],
    );
  }
}

mixin TextSteganographyResultPresentation<
  TConfig extends TextSteganographyPageConfig
>
    on TextSteganographyPageStateBase<TConfig> {
  @override
  Widget textSteganographyBuildActions(BuildContext context) {
    final state = textSteganographyState;
    final minimum =
        state.profile.transportFormat == TextSteganographyTransportFormat.cvc1
        ? state.profile.minimumCarriersForPayload(0)
        : state.profile.minimumCarriers(
            state.mode == TextSteganographyMode.encode
                ? state.bucket
                : TextSteganographyBucket.small,
          );
    final canRun =
        !textSteganographyUiBusy &&
        state.hasCarriers &&
        state.admittedCarrierCount >= minimum;
    return _TextSteganographySection(
      title: cryptoToolText(context, 'toolbox.crypto.text_stego.actions.title'),
      child: Wrap(
        spacing: 8,
        runSpacing: 8,
        children: <Widget>[
          FilledButton.icon(
            key: const ValueKey<String>('text_steganography_run'),
            onPressed: canRun
                ? state.mode == TextSteganographyMode.encode
                      ? textSteganographyEncode
                      : textSteganographyDecode
                : null,
            icon: Icon(
              state.mode == TextSteganographyMode.encode
                  ? Icons.lock_rounded
                  : Icons.lock_open_rounded,
            ),
            label: Text(
              cryptoToolText(
                context,
                state.mode == TextSteganographyMode.encode
                    ? 'toolbox.crypto.text_stego.actions.encode'
                    : 'toolbox.crypto.text_stego.actions.decode',
              ),
            ),
          ),
          if (state.encodedOutputAvailable)
            OutlinedButton.icon(
              key: const ValueKey<String>('text_steganography_save'),
              onPressed: textSteganographySaveBusy
                  ? null
                  : textSteganographySave,
              icon: const Icon(Icons.save_alt_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.text_stego.actions.save',
                ),
              ),
            ),
          if (state.decodedPayloadAvailable)
            OutlinedButton.icon(
              key: const ValueKey<String>('text_steganography_reveal'),
              onPressed: textSteganographyPromptBusy
                  ? null
                  : textSteganographyReveal,
              icon: const Icon(Icons.visibility_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  'toolbox.crypto.text_stego.actions.reveal',
                ),
              ),
            ),
          if (state.decodedPayloadAvailable &&
              textSteganographyDecodedIdentity != null)
            CommunicationExchangeReturn(
              text: SecureCommunicationExchangeCodec.encodePublicIdentityToken(
                textSteganographyDecodedIdentity!,
              ),
              enabled: !textSteganographyUiBusy,
              onReturn: widget.onExchangeReturn,
            ),
        ],
      ),
    );
  }

  @override
  Widget textSteganographyBuildEvidence(BuildContext context) {
    final state = textSteganographyState;
    final profile = state.profile;
    return _TextSteganographySection(
      title: cryptoToolText(
        context,
        'toolbox.crypto.text_stego.evidence.title',
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          _EvidenceRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.evidence.validation',
            ),
            value: cryptoToolText(
              context,
              profile.nativeId ==
                      TextSteganographyProfileId.chineseLongform.nativeId
                  ? 'toolbox.crypto.text_stego.evidence.functional_experiment'
                  : 'toolbox.crypto.text_stego.evidence.experimental',
            ),
          ),
          _EvidenceRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.evidence.profile',
            ),
            value: '${profile.profileId} / ${profile.policyId}',
          ),
          _EvidenceRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.evidence.resource',
            ),
            value: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.evidence.resource_value',
              params: <String, Object?>{
                'magic': profile.resourceMagic,
                'schema': profile.resourceSchema,
                'size': formatCryptoBytes(profile.resourceBytes),
              },
            ),
          ),
          _EvidenceRow(
            label: 'SHA-256',
            value: profile.resourceSha256,
            selectable: true,
          ),
          _EvidenceRow(
            label: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.evidence.bucket',
            ),
            value: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.evidence.bucket_value',
              params: <String, Object?>{
                'bytes': state.profile.maximumPayload(state.bucket),
                'carriers': state.requiredCarriers,
              },
            ),
          ),
          const SizedBox(height: 10),
          _EvidenceNotice(
            icon: Icons.science_outlined,
            text: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.evidence.caveat',
            ),
          ),
          const SizedBox(height: 8),
          _EvidenceNotice(
            icon: Icons.rule_rounded,
            text: cryptoToolText(
              context,
              state.profile.transportFormat ==
                      TextSteganographyTransportFormat.cvc1
                  ? 'toolbox.crypto.text_stego.evidence.cvc1_admission'
                  : 'toolbox.crypto.text_stego.evidence.admission',
              params: <String, Object?>{
                'bits': TextSteganographyProfile.probabilityAdmissionBits,
                'safety':
                    TextSteganographyProfile.probabilityAdmissionSafetyBits,
                'window':
                    TextSteganographyProfile.probabilityAdmissionWindowCarriers,
              },
            ),
          ),
          const SizedBox(height: 8),
          _EvidenceNotice(
            icon: Icons.history_toggle_off_rounded,
            text: cryptoToolText(
              context,
              'toolbox.crypto.text_stego.evidence.replay',
            ),
          ),
        ],
      ),
    );
  }
}

Widget _buildTextSteganographyDecodeBucketFact(
  BuildContext context,
  TextSteganographyPublicState state,
) {
  return Text(
    cryptoToolText(
      context,
      state.decodedPayloadAvailable
          ? 'toolbox.crypto.text_stego.bucket.detected'
          : 'toolbox.crypto.text_stego.bucket.decode_auto',
      params: <String, Object?>{
        'bytes': state.profile.maximumPayload(state.bucket),
        'carriers': state.requiredCarriers,
      },
    ),
    softWrap: true,
  );
}

final class _TextSteganographySection extends StatelessWidget {
  const _TextSteganographySection({required this.title, required this.child});

  final String title;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    return DecoratedBox(
      decoration: BoxDecoration(
        border: Border(
          top: BorderSide(color: Theme.of(context).colorScheme.outlineVariant),
        ),
      ),
      child: Padding(
        padding: const EdgeInsets.only(top: 14),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(
              title,
              style: Theme.of(context).textTheme.titleMedium
                  ?.copyWith(fontWeight: FontWeight.w800),
            ),
            const SizedBox(height: 12),
            child,
          ],
        ),
      ),
    );
  }
}

final class _Choice<T> {
  const _Choice({required this.value, required this.icon, required this.label});

  final T value;
  final IconData icon;
  final String label;
}

final class _AdaptiveChoice<T> extends StatelessWidget {
  const _AdaptiveChoice({
    required this.value,
    required this.choices,
    required this.enabled,
    required this.onChanged,
    super.key,
  });

  final T value;
  final List<_Choice<T>> choices;
  final bool enabled;
  final ValueChanged<T> onChanged;

  @override
  Widget build(BuildContext context) {
    return LayoutBuilder(
      builder: (context, constraints) {
        final scaledBody = MediaQuery.textScalerOf(context).scale(14);
        if (constraints.maxWidth < 380 || scaledBody > 20) {
          return Wrap(
            spacing: 8,
            runSpacing: 8,
            children: choices
                .map(
                  (choice) => ChoiceChip(
                    avatar: Icon(choice.icon, size: 18),
                    label: Text(choice.label, softWrap: true),
                    selected: choice.value == value,
                    onSelected: enabled ? (_) => onChanged(choice.value) : null,
                  ),
                )
                .toList(growable: false),
          );
        }
        return SegmentedButton<T>(
          expandedInsets: EdgeInsets.zero,
          segments: choices
              .map(
                (choice) => ButtonSegment<T>(
                  value: choice.value,
                  icon: Icon(choice.icon),
                  label: Text(choice.label, softWrap: true),
                ),
              )
              .toList(growable: false),
          selected: <T>{value},
          onSelectionChanged: enabled
              ? (selection) => onChanged(selection.single)
              : null,
        );
      },
    );
  }
}

final class _Metric extends StatelessWidget {
  const _Metric({required this.label, required this.value});

  final String label;
  final String value;

  @override
  Widget build(BuildContext context) {
    return Container(
      constraints: const BoxConstraints(minWidth: 96),
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 8),
      decoration: BoxDecoration(
        border: Border.all(color: Theme.of(context).colorScheme.outlineVariant),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: <Widget>[
          Text(label, style: Theme.of(context).textTheme.labelSmall),
          const SizedBox(height: 2),
          Text(value, style: Theme.of(context).textTheme.titleSmall),
        ],
      ),
    );
  }
}

final class _EvidenceRow extends StatelessWidget {
  const _EvidenceRow({
    required this.label,
    required this.value,
    this.selectable = false,
  });

  final String label;
  final String value;
  final bool selectable;

  @override
  Widget build(BuildContext context) {
    final valueWidget = selectable
        ? SelectableText(value, style: Theme.of(context).textTheme.bodySmall)
        : Text(value, softWrap: true);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 5),
      child: LayoutBuilder(
        builder: (context, constraints) {
          if (constraints.maxWidth < 420) {
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(label, style: Theme.of(context).textTheme.labelMedium),
                const SizedBox(height: 3),
                valueWidget,
              ],
            );
          }
          return Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: <Widget>[
              SizedBox(
                width: 126,
                child: Text(
                  label,
                  style: Theme.of(context).textTheme.labelMedium,
                ),
              ),
              const SizedBox(width: 10),
              Expanded(child: valueWidget),
            ],
          );
        },
      ),
    );
  }
}

final class _EvidenceNotice extends StatelessWidget {
  const _EvidenceNotice({required this.icon, required this.text});

  final IconData icon;
  final String text;

  @override
  Widget build(BuildContext context) {
    return Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: <Widget>[
        Icon(icon, size: 19, color: _textSteganographyAccent),
        const SizedBox(width: 8),
        Expanded(child: Text(text, softWrap: true)),
      ],
    );
  }
}

final class _TextSteganographyBusyOverlay extends StatelessWidget {
  const _TextSteganographyBusyOverlay({
    required this.message,
    required this.progress,
    required this.onCancel,
  });

  final String message;
  final double? progress;
  final VoidCallback? onCancel;

  @override
  Widget build(BuildContext context) {
    return Material(
      elevation: 8,
      borderRadius: BorderRadius.circular(8),
      clipBehavior: Clip.antiAlias,
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: <Widget>[
            LinearProgressIndicator(
              key: const ValueKey<String>('text_steganography_progress'),
              value: progress,
              minHeight: 4,
              color: _textSteganographyAccent,
            ),
            const SizedBox(height: 10),
            Text(message, softWrap: true),
            if (onCancel != null) ...<Widget>[
              const SizedBox(height: 10),
              Align(
                alignment: AlignmentDirectional.centerEnd,
                child: OutlinedButton.icon(
                  key: const ValueKey<String>('text_steganography_cancel'),
                  onPressed: onCancel,
                  icon: const Icon(Icons.close_rounded),
                  label: Text(
                    MaterialLocalizations.of(context).cancelButtonLabel,
                  ),
                ),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
