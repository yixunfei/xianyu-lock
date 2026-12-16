import 'package:flutter/material.dart';

import '../../../features/secure_communication/application/runtime_capability_admission.dart';
import '../../../features/secure_communication/domain/conversation_models.dart';
import '../../../features/secure_communication/domain/persistence_capability_models.dart';
import '../../../features/secure_communication/domain/platform_security_capability_models.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native.dart';
import '../../../features/secure_communication/infrastructure/platform/secure_communication_runtime_probe.dart';
import '../../../i18n/app_i18n.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';
import 'secure_communication_identity_state.dart';

final class SecureCommunicationRuntimeState {
  const SecureCommunicationRuntimeState({
    required this.nativeCapabilities,
    required this.platformSecurity,
    required this.admission,
  });

  factory SecureCommunicationRuntimeState.fromProbe(
    SecureCommunicationRuntimeProbeResult? result,
  ) {
    if (result != null) {
      return SecureCommunicationRuntimeState(
        nativeCapabilities: result.nativeCapabilities,
        platformSecurity: result.platformSecurity,
        admission: result.admission,
      );
    }
    final platform = SecurePlatformSecuritySnapshot.unavailable(
      platform: SecureCommunicationPlatform.unsupported,
      reason: SecurePlatformCapabilityReason.probeFailed,
    );
    return SecureCommunicationRuntimeState(
      nativeCapabilities: SecureCommunicationNativeCapabilities.unavailable,
      platformSecurity: platform,
      admission: SecureCommunicationRuntimeAdmission(
        nativeAbiCompatible: false,
        identityAvailable: false,
        identityRecoveryAvailable: false,
        nativeDeviceKeyBindingAvailable: false,
        mlsProviderAvailable: false,
        protectedMessageIoAvailable: false,
        nativeEncryptedStorageAvailable: false,
        nativeDurableTransactionsAvailable: false,
        nativeRollbackProtectionAvailable: false,
        softwareEphemeralProviderAvailable: false,
        platform: platform,
      ),
    );
  }

  final SecureCommunicationNativeCapabilities nativeCapabilities;
  final SecurePlatformSecuritySnapshot platformSecurity;
  final SecureCommunicationRuntimeAdmission admission;

  bool get mlsProviderAvailable => admission.mlsProviderAvailable;

  bool get softwareEphemeralAvailable =>
      admission.softwareEphemeralProviderAvailable;

  bool get protectedSurfaceAvailable => admission.protectedSurfaceAvailable;

  SecurePersistenceCapabilities get persistenceCapabilities =>
      admission.persistenceCapabilities;

  bool get identityAvailable => nativeCapabilities.identity;

  bool get invitationAvailable => nativeCapabilities.invitation;

  bool get capsuleInspectionAvailable => nativeCapabilities.capsuleInspection;

  bool isTransportAvailable(SecureTransportKind kind) => switch (kind) {
    SecureTransportKind.relay => nativeCapabilities.relay,
    SecureTransportKind.lan => nativeCapabilities.lanQuic,
    SecureTransportKind.ble => nativeCapabilities.bleGatt,
    SecureTransportKind.mailbox => nativeCapabilities.mailbox,
    SecureTransportKind.publicCarrier =>
      nativeCapabilities.publicCardLifecycle && nativeCapabilities.stegoCarrier,
    _ => false,
  };

  bool get hasLocalCapabilities => nativeCapabilities.anyCoreCapability;

  /// The page defaults to strict mode, so the ready indicator must include
  /// every capability that strict admission requires. Identity and MLS alone
  /// do not guarantee that encrypted conversation state can be committed.
  bool messagingAvailableFor(SecureCommunicationProfile profile) =>
      isProfileAvailable(profile);

  bool isProfileAvailable(SecureCommunicationProfile profile) =>
      admission.isProfileAvailable(profile);

  List<SecureCommunicationAdmissionGate> missingGatesFor(
    SecureCommunicationProfile profile,
  ) => admission.missingGatesFor(profile);
}

final class SecureCommunicationReadinessBanner extends StatelessWidget {
  const SecureCommunicationReadinessBanner({
    super.key,
    required this.runtimeState,
    required this.profile,
    required this.refreshing,
    this.identityState,
  });

  final SecureCommunicationRuntimeState runtimeState;
  final SecureCommunicationProfile profile;
  final bool refreshing;
  final SecureCommunicationIdentityState? identityState;

  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    final scheme = Theme.of(context).colorScheme;
    final ready = !refreshing && runtimeState.messagingAvailableFor(profile);
    final partial = !ready && runtimeState.hasLocalCapabilities;
    return ToolboxSurfaceCard(
      color: scheme.surfaceContainerLow,
      shadowOpacity: 0,
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Icon(
            refreshing
                ? Icons.sync_rounded
                : ready
                ? Icons.verified_user_rounded
                : partial
                ? Icons.info_outline_rounded
                : Icons.lock_clock_rounded,
            color: refreshing
                ? scheme.onSurfaceVariant
                : ready
                ? scheme.primary
                : partial
                ? scheme.tertiary
                : scheme.error,
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(
                  i18n.t(
                    refreshing
                        ? 'toolbox.crypto.secure_communication.capability_probing'
                        : identityState ==
                              SecureCommunicationIdentityState.checking
                        ? 'toolbox.crypto.secure_communication.identity_opening'
                        : identityState ==
                              SecureCommunicationIdentityState.missing
                        ? 'toolbox.crypto.secure_communication.identity_required'
                        : ready
                        ? 'toolbox.crypto.secure_communication.available'
                        : partial
                        ? 'toolbox.crypto.secure_communication.partial'
                        : 'toolbox.crypto.secure_communication.experimental',
                  ),
                  style: Theme.of(context).textTheme.titleSmall
                      ?.copyWith(fontWeight: FontWeight.w800),
                ),
                if (identityState == null) ...[
                  const SizedBox(height: 3),
                  Text(
                    i18n.t(
                      refreshing
                          ? 'toolbox.crypto.secure_communication.capability_probe_detail'
                          : ready || partial
                          ? 'toolbox.crypto.secure_communication.not_audit'
                          : 'toolbox.crypto.secure_communication.provider_unavailable',
                    ),
                    style: Theme.of(context).textTheme.bodySmall
                        ?.copyWith(color: scheme.onSurfaceVariant),
                  ),
                ],
              ],
            ),
          ),
        ],
      ),
    );
  }
}

final class SecureCommunicationCapabilityPanel extends StatelessWidget {
  const SecureCommunicationCapabilityPanel({
    super.key,
    required this.title,
    required this.rows,
  });

  final String title;
  final List<SecureCommunicationCapabilityRow> rows;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return ToolboxSurfaceCard(
      shadowOpacity: 0,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            title,
            style: theme.textTheme.titleSmall?.copyWith(
              fontWeight: FontWeight.w800,
            ),
          ),
          const SizedBox(height: 8),
          for (final row in rows) ...<Widget>[
            SecureCommunicationCapabilityRowView(row: row),
            if (row != rows.last)
              Divider(height: 1, color: theme.colorScheme.outlineVariant),
          ],
        ],
      ),
    );
  }
}

final class SecureCommunicationCapabilityRow {
  const SecureCommunicationCapabilityRow({
    required this.label,
    required this.state,
    required this.detail,
  });

  final String label;
  final SecureCapabilityState state;
  final String detail;
}

final class SecureCommunicationCapabilityRowView extends StatelessWidget {
  const SecureCommunicationCapabilityRowView({required this.row, super.key});

  final SecureCommunicationCapabilityRow row;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final color = switch (row.state) {
      SecureCapabilityState.supported => scheme.primary,
      SecureCapabilityState.degraded => scheme.tertiary,
      SecureCapabilityState.unavailable => scheme.error,
      SecureCapabilityState.unverified => scheme.onSurfaceVariant,
    };
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 10),
      child: Row(
        children: <Widget>[
          Icon(Icons.circle, size: 9, color: color),
          const SizedBox(width: 10),
          Expanded(child: Text(row.label)),
          Flexible(
            child: Text(
              row.detail,
              textAlign: TextAlign.end,
              style: Theme.of(context).textTheme.bodySmall
                  ?.copyWith(color: color, fontWeight: FontWeight.w700),
            ),
          ),
        ],
      ),
    );
  }
}
