import 'package:flutter/material.dart';

import '../../../features/secure_communication/application/runtime_capability_admission.dart';
import '../../../features/secure_communication/domain/conversation_models.dart';
import '../../../i18n/app_i18n.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';
import 'secure_communication_page_components.dart';
import 'secure_communication_diagnostic_button.dart';
import 'secure_communication_capability_details.dart';

final class SecureCommunicationProfilePanel extends StatelessWidget {
  const SecureCommunicationProfilePanel({
    required this.profile,
    required this.hostActive,
    required this.refreshing,
    required this.awaitingIdentity,
    required this.runtimeState,
    required this.softwareEphemeralAcknowledged,
    required this.onProfileChanged,
    required this.admissionGateLabel,
    super.key,
  });
  final SecureCommunicationProfile profile;
  final bool hostActive;
  final bool refreshing;
  final bool awaitingIdentity;
  final SecureCommunicationRuntimeState runtimeState;
  final bool softwareEphemeralAcknowledged;
  final ValueChanged<SecureCommunicationProfile> onProfileChanged;
  final String Function(AppI18n, SecureCommunicationAdmissionGate)
  admissionGateLabel;
  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    final state = runtimeState;
    final theme = Theme.of(context);
    final strictAvailable =
        hostActive &&
        !refreshing &&
        state.isProfileAvailable(SecureCommunicationProfile.strictV1);
    final balancedAvailable =
        hostActive &&
        !refreshing &&
        state.isProfileAvailable(SecureCommunicationProfile.balancedV1);
    final softwareEphemeralAvailable =
        hostActive &&
        !refreshing &&
        state.isProfileAvailable(
          SecureCommunicationProfile.softwareEphemeralV1,
        );
    final missingGates = state.missingGatesFor(profile);
    return ToolboxSurfaceCard(
      shadowOpacity: 0,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          const SecureCommunicationDiagnosticButton(),
          Text(
            i18n.t('toolbox.crypto.secure_communication.profile'),
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w800,
            ),
          ),
          const SizedBox(height: 10),
          _profileSelector(
            i18n,
            strictAvailable,
            balancedAvailable,
            softwareEphemeralAvailable,
          ),
          if (profile == SecureCommunicationProfile.strictV1 &&
              hostActive &&
              !strictAvailable &&
              !refreshing &&
              !awaitingIdentity) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              i18n.t('toolbox.crypto.secure_communication.strict_unavailable'),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.error,
              ),
            ),
          ],
          if (profile.isSoftwareEphemeral &&
              softwareEphemeralAvailable) ...<Widget>[
            const SizedBox(height: 8),
            Text(
              softwareEphemeralAcknowledged
                  ? i18n.t(
                      'toolbox.crypto.secure_communication.profile.ephemeral_acknowledged',
                    )
                  : i18n.t(
                      'toolbox.crypto.secure_communication.profile.ephemeral_unacknowledged',
                    ),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.tertiary,
              ),
            ),
          ],
          if (refreshing) ...<Widget>[
            const SizedBox(height: 6),
            Text(
              i18n.t('toolbox.crypto.secure_communication.capability_probing'),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ] else if (missingGates.isNotEmpty && !awaitingIdentity) ...<Widget>[
            const SizedBox(height: 6),
            Text(
              '${i18n.t('toolbox.crypto.secure_communication.missing_gates')}: '
              '${missingGates.map((gate) => admissionGateLabel(i18n, gate)).join(', ')}',
              key: const ValueKey<String>('secure_communication_missing_gates'),
              style: theme.textTheme.bodySmall?.copyWith(
                color: theme.colorScheme.onSurfaceVariant,
              ),
            ),
          ],
          if (!refreshing)
            SecureCommunicationCapabilityDetails(
              admission: state.admission,
              profile: profile,
              gateLabel: admissionGateLabel,
            ),
        ],
      ),
    );
  }

  Widget _profileSelector(
    AppI18n i18n,
    bool strictAvailable,
    bool balancedAvailable,
    bool softwareEphemeralAvailable,
  ) => SingleChildScrollView(
    scrollDirection: Axis.horizontal,
    child: SegmentedButton<SecureCommunicationProfile>(
      segments: <ButtonSegment<SecureCommunicationProfile>>[
        ButtonSegment<SecureCommunicationProfile>(
          value: SecureCommunicationProfile.strictV1,
          label: Text(
            i18n.t('toolbox.crypto.secure_communication.profile.strict'),
          ),
          icon: const Icon(Icons.shield_outlined),
          enabled: strictAvailable,
        ),
        ButtonSegment<SecureCommunicationProfile>(
          value: SecureCommunicationProfile.balancedV1,
          label: Text(
            i18n.t('toolbox.crypto.secure_communication.profile.balanced'),
          ),
          icon: const Icon(Icons.tune_rounded),
          enabled: balancedAvailable,
        ),
        ButtonSegment<SecureCommunicationProfile>(
          value: SecureCommunicationProfile.softwareEphemeralV1,
          label: Text(
            i18n.t('toolbox.crypto.secure_communication.profile.ephemeral'),
          ),
          icon: const Icon(Icons.timer_outlined),
          enabled: softwareEphemeralAvailable,
        ),
      ],
      selected: <SecureCommunicationProfile>{profile},
      onSelectionChanged: (selected) {
        if (selected.isNotEmpty) {
          onProfileChanged(selected.first);
        }
      },
    ),
  );
}
