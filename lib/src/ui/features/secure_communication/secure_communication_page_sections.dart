import 'package:flutter/material.dart';

import '../../../features/secure_communication/domain/conversation_models.dart';
import '../../../features/secure_communication/domain/platform_security_capability_models.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../i18n/app_i18n.dart';
import '../../pages/toolbox/toolbox_ui_components.dart';
import 'secure_communication_page_components.dart';
import 'secure_communication_channel_status.dart';

final class SecureCommunicationPageSections extends StatelessWidget {
  const SecureCommunicationPageSections({
    required this.profile,
    required this.runtimeState,
    required this.channelCapabilities,
    required this.capabilitiesRefreshing,
    required this.onCreateIdentity,
    required this.onInspectCapsule,
    required this.onFocusDurablePanel,
    super.key,
  });
  final SecureCommunicationProfile profile;
  final SecureCommunicationRuntimeState runtimeState;
  final List<SecureTransportCapability> channelCapabilities;
  final bool capabilitiesRefreshing;
  final void Function(BuildContext, AppI18n) onCreateIdentity, onInspectCapsule;
  final VoidCallback onFocusDurablePanel;
  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    return Column(
      children: [
        _buildIdentityPanel(i18n, runtimeState),
        const SizedBox(height: 14),
        _buildSecurityFoundationPanel(i18n, runtimeState),
        const SizedBox(height: 14),
        _buildTransportPanel(i18n, runtimeState),
        const SizedBox(height: 14),
        _buildActionPanel(context, i18n, runtimeState),
      ],
    );
  }

  Widget _buildIdentityPanel(
    AppI18n i18n,
    SecureCommunicationRuntimeState state,
  ) {
    return SecureCommunicationCapabilityPanel(
      title: i18n.t('toolbox.crypto.secure_communication.identity'),
      rows: <SecureCommunicationCapabilityRow>[
        SecureCommunicationCapabilityRow(
          label: i18n.t('toolbox.crypto.secure_communication.native_identity'),
          state: _capabilityState(state.identityAvailable),
          detail: _capabilityDetail(i18n, state.identityAvailable),
        ),
        SecureCommunicationCapabilityRow(
          label: i18n.t('toolbox.crypto.secure_communication.invitation_codec'),
          state: _capabilityState(state.invitationAvailable),
          detail: _capabilityDetail(i18n, state.invitationAvailable),
        ),
        SecureCommunicationCapabilityRow(
          label: i18n.t(
            'toolbox.crypto.secure_communication.capsule_inspection',
          ),
          state: _capabilityState(state.capsuleInspectionAvailable),
          detail: _capabilityDetail(i18n, state.capsuleInspectionAvailable),
        ),
        SecureCommunicationCapabilityRow(
          label: i18n.t('toolbox.crypto.secure_communication.mls_provider'),
          state: state.mlsProviderAvailable
              ? SecureCapabilityState.supported
              : SecureCapabilityState.unavailable,
          detail: state.mlsProviderAvailable
              ? i18n.t('toolbox.crypto.secure_communication.available')
              : i18n.t(
                  'toolbox.crypto.secure_communication.provider_unavailable',
                ),
        ),
        SecureCommunicationCapabilityRow(
          label: i18n.t('toolbox.crypto.secure_communication.suite'),
          state: SecureCapabilityState.unverified,
          detail: 'MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519',
        ),
      ],
    );
  }

  SecureCapabilityState _capabilityState(bool available) => available
      ? SecureCapabilityState.supported
      : SecureCapabilityState.unavailable;

  String _capabilityDetail(AppI18n i18n, bool available) => available
      ? i18n.t('toolbox.crypto.secure_communication.available')
      : i18n.t('toolbox.crypto.secure_communication.unavailable');

  Widget _buildSecurityFoundationPanel(
    AppI18n i18n,
    SecureCommunicationRuntimeState state,
  ) {
    final admission = state.admission;
    return SecureCommunicationCapabilityPanel(
      title: i18n.t('toolbox.crypto.secure_communication.security_foundation'),
      rows: <SecureCommunicationCapabilityRow>[
        _booleanCapabilityRow(
          i18n,
          'toolbox.crypto.secure_communication.gate.protected_message_io',
          admission.protectedMessageIoAvailable,
        ),
        _platformCapabilityRow(
          i18n,
          'toolbox.crypto.secure_communication.gate.protected_display',
          state.platformSecurity.protectedDisplay,
        ),
        _platformCapabilityRow(
          i18n,
          'toolbox.crypto.secure_communication.gate.native_secret_handles',
          state.platformSecurity.nativeSecretHandles,
        ),
        _platformCapabilityRow(
          i18n,
          'toolbox.crypto.secure_communication.gate.platform_device_key_wrapping',
          state.platformSecurity.deviceKeyWrapping,
        ),
        _platformCapabilityRow(
          i18n,
          'toolbox.crypto.secure_communication.gate.platform_encrypted_record_store',
          state.platformSecurity.encryptedRecordStore,
        ),
        _booleanCapabilityRow(
          i18n,
          'toolbox.crypto.secure_communication.gate.durable_identity_recovery',
          admission.identityRecoveryAvailable &&
              admission.nativeDurableTransactionsAvailable,
        ),
        _platformCapabilityRow(
          i18n,
          'toolbox.crypto.secure_communication.gate.platform_exact_rollback_checkpoint',
          state.platformSecurity.exactRollbackCheckpoint,
        ),
        _platformCapabilityRow(
          i18n,
          'toolbox.crypto.secure_communication.gate.native_pairing_confirmation',
          state.platformSecurity.nativePairingConfirmation,
        ),
      ],
    );
  }

  SecureCommunicationCapabilityRow _booleanCapabilityRow(
    AppI18n i18n,
    String labelKey,
    bool available,
  ) => SecureCommunicationCapabilityRow(
    label: i18n.t(labelKey),
    state: _capabilityState(available),
    detail: _capabilityDetail(i18n, available),
  );

  SecureCommunicationCapabilityRow _platformCapabilityRow(
    AppI18n i18n,
    String labelKey,
    SecurePlatformPrimitiveCapability capability,
  ) => SecureCommunicationCapabilityRow(
    label: i18n.t(labelKey),
    state: _platformCapabilityState(capability.state),
    detail: i18n.t(
      'toolbox.crypto.secure_communication.reason.${capability.reason.wireName}',
    ),
  );

  SecureCapabilityState _platformCapabilityState(
    SecurePlatformCapabilityState state,
  ) => switch (state) {
    SecurePlatformCapabilityState.supported => SecureCapabilityState.supported,
    SecurePlatformCapabilityState.degraded => SecureCapabilityState.degraded,
    SecurePlatformCapabilityState.unavailable =>
      SecureCapabilityState.unavailable,
    SecurePlatformCapabilityState.unverified =>
      SecureCapabilityState.unverified,
    SecurePlatformCapabilityState.notObserved =>
      SecureCapabilityState.unavailable,
  };

  Widget _buildTransportPanel(
    AppI18n i18n,
    SecureCommunicationRuntimeState state,
  ) {
    return SecureCommunicationCapabilityPanel(
      title: i18n.t('toolbox.crypto.secure_communication.transports'),
      rows: <SecureCommunicationCapabilityRow>[
        for (final kind in <SecureTransportKind>[
          SecureTransportKind.direct,
          SecureTransportKind.relay,
          SecureTransportKind.lan,
          SecureTransportKind.ble,
          SecureTransportKind.mailbox,
          SecureTransportKind.publicCarrier,
          SecureTransportKind.airGap,
        ])
          SecureCommunicationCapabilityRow(
            label: _transportLabel(i18n, kind),
            state: _transportCapabilityState(kind, state),
            detail: _transportCapabilityDetail(i18n, kind, state),
          ),
      ],
    );
  }

  String _transportLabel(AppI18n i18n, SecureTransportKind kind) {
    final key = switch (kind) {
      SecureTransportKind.relay =>
        'toolbox.crypto.secure_communication.transport.relay',
      SecureTransportKind.lan =>
        'toolbox.crypto.secure_communication.transport.lan',
      SecureTransportKind.ble =>
        'toolbox.crypto.secure_communication.transport.ble',
      SecureTransportKind.mailbox =>
        'toolbox.crypto.secure_communication.transport.mailbox',
      SecureTransportKind.publicCarrier =>
        'toolbox.crypto.secure_communication.transport.public_carrier',
      SecureTransportKind.automatic =>
        'toolbox.crypto.secure_communication.transport.automatic',
      SecureTransportKind.direct =>
        'toolbox.crypto.secure_communication.transport.direct',
      SecureTransportKind.airGap =>
        'toolbox.crypto.secure_communication.transport.air_gap',
    };
    return i18n.t(key);
  }

  SecureCapabilityState _transportCapabilityState(
    SecureTransportKind kind,
    SecureCommunicationRuntimeState state,
  ) {
    final current = channelCapabilities
        .where((value) => value.kind == kind)
        .firstOrNull;
    if (current != null) return current.state;
    return state.isTransportAvailable(kind)
        ? SecureCapabilityState.supported
        : SecureCapabilityState.unavailable;
  }

  String _transportCapabilityDetail(
    AppI18n i18n,
    SecureTransportKind kind,
    SecureCommunicationRuntimeState state,
  ) {
    final capability = channelCapabilities
        .where((value) => value.kind == kind)
        .firstOrNull;
    if (state.isProfileAvailable(profile) && capability != null) {
      final setup = communicationChannelSetupDetail(capability, i18n: i18n);
      if (setup != null) return setup;
    }
    return i18n.t(switch (_transportCapabilityState(kind, state)) {
      SecureCapabilityState.supported || SecureCapabilityState.degraded =>
        'toolbox.crypto.secure_communication.available',
      _ => 'toolbox.crypto.secure_communication.unavailable',
    });
  }

  Widget _buildActionPanel(
    BuildContext context,
    AppI18n i18n,
    SecureCommunicationRuntimeState state,
  ) {
    return ToolboxSurfaceCard(
      shadowOpacity: 0,
      child: Wrap(
        spacing: 10,
        runSpacing: 10,
        children: <Widget>[
          FilledButton.icon(
            key: const ValueKey<String>(
              'secure_communication_identity_self_test',
            ),
            onPressed: state.identityAvailable
                ? () => onCreateIdentity(context, i18n)
                : null,
            icon: const Icon(Icons.badge_outlined),
            label: Text(
              i18n.t('toolbox.crypto.secure_communication.create_identity'),
            ),
          ),
          FilledButton.icon(
            key: const ValueKey<String>(
              'secure_communication_create_invitation',
            ),
            onPressed:
                !capabilitiesRefreshing &&
                    state.invitationAvailable &&
                    state.isProfileAvailable(profile)
                ? onFocusDurablePanel
                : null,
            icon: const Icon(Icons.qr_code_2_rounded),
            label: Text(
              i18n.t('toolbox.crypto.secure_communication.create_invitation'),
            ),
          ),
          OutlinedButton.icon(
            key: const ValueKey<String>(
              'secure_communication_verify_invitation',
            ),
            onPressed:
                !capabilitiesRefreshing && state.isProfileAvailable(profile)
                ? onFocusDurablePanel
                : null,
            icon: const Icon(Icons.verified_rounded),
            label: Text(
              i18n.t('toolbox.crypto.secure_communication.verify_invitation'),
            ),
          ),
          OutlinedButton.icon(
            key: const ValueKey<String>('secure_communication_inspect_capsule'),
            onPressed: state.capsuleInspectionAvailable
                ? () => onInspectCapsule(context, i18n)
                : null,
            icon: const Icon(Icons.fact_check_outlined),
            label: Text(
              i18n.t('toolbox.crypto.secure_communication.inspect_capsule'),
            ),
          ),
        ],
      ),
    );
  }
}
