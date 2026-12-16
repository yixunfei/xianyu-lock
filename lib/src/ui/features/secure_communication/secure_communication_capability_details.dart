import 'package:flutter/material.dart';

import '../../../features/secure_communication/application/runtime_capability_admission.dart';
import '../../../features/secure_communication/application/runtime_capability_diagnostics.dart';
import '../../../features/secure_communication/domain/conversation_models.dart';
import '../../../i18n/app_i18n.dart';

final class SecureCommunicationCapabilityDetails extends StatelessWidget {
  const SecureCommunicationCapabilityDetails({
    required this.admission,
    required this.profile,
    required this.gateLabel,
    super.key,
  });

  final SecureCommunicationRuntimeAdmission admission;
  final SecureCommunicationProfile profile;
  final String Function(AppI18n, SecureCommunicationAdmissionGate) gateLabel;

  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    final diagnostics = communicationGateDiagnostics(admission, profile);
    return ExpansionTile(
      key: const ValueKey('secure_communication_capability_details'),
      tilePadding: EdgeInsets.zero,
      title: Text(
        AppI18n(Localizations.localeOf(context).languageCode).t(
          'toolbox.crypto.secure_communication.capability_details.capabilities_and_next_steps',
        ),
      ),
      children: [
        Text(
          AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.capability_details.these_are_the_last_probe_results_reopen',
          ),
        ),
        for (final value in const [
          SecureCommunicationProfile.strictV1,
          SecureCommunicationProfile.balancedV1,
          SecureCommunicationProfile.softwareEphemeralV1,
        ])
          ListTile(
            dense: true,
            title: Text(value.wireName),
            trailing: Text(
              admission.isProfileAvailable(value)
                  ? (AppI18n(Localizations.localeOf(context).languageCode).t(
                      'toolbox.crypto.secure_communication.capability_details.admitted',
                    ))
                  : (AppI18n(Localizations.localeOf(context).languageCode)
                        .t('toolbox.crypto.secure_communication.unavailable')),
            ),
          ),
        for (final diagnostic in diagnostics)
          ListTile(
            title: Text(gateLabel(i18n, diagnostic.gate)),
            subtitle: Text(
              '${_advice(diagnostic.action, i18n)}\n${diagnostic.code}',
              key: ValueKey(diagnostic.code),
            ),
          ),
      ],
    );
  }
}

String _advice(CommunicationDiagnosticAction action, AppI18n i18n) {
  final key = switch (action) {
    CommunicationDiagnosticAction.supportedDevice =>
      'toolbox.crypto.secure_communication.capability_details.advice_0',
    CommunicationDiagnosticAction.reopenApplication =>
      'toolbox.crypto.secure_communication.capability_details.advice_1',
    CommunicationDiagnosticAction.stopCapture =>
      'toolbox.crypto.secure_communication.capability_details.advice_2',
    CommunicationDiagnosticAction.unlockDevice =>
      'toolbox.crypto.secure_communication.capability_details.advice_3',
    CommunicationDiagnosticAction.hardwareDevice =>
      'toolbox.crypto.secure_communication.capability_details.advice_4',
    CommunicationDiagnosticAction.prepareIdentity =>
      'toolbox.crypto.secure_communication.capability_details.advice_5',
    CommunicationDiagnosticAction.repairStorage =>
      'toolbox.crypto.secure_communication.capability_details.advice_6',
    CommunicationDiagnosticAction.updateApplication =>
      'toolbox.crypto.secure_communication.capability_details.advice_7',
    CommunicationDiagnosticAction.inspectDiagnostics =>
      'toolbox.crypto.secure_communication.capability_details.advice_8',
  };
  return i18n.t(key);
}
