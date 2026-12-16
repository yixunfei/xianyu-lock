import '../../application/durable_identity_ports.dart';
import '../../application/durable_pairing_ports.dart';
import '../../application/durable_session_use_cases.dart';
import '../../application/durable_workflow_controller.dart';
import 'secure_communication_native.dart';

SecureCommunicationDurableWorkflowController
createSecureCommunicationDurableWorkflow({
  required bool Function() runtimeAdmitted,
  required Future<void> Function() revalidate,
}) {
  const gateway = SecureCommunicationNativeGateway();
  return SecureCommunicationDurableWorkflowController(
    identities: const SecureCommunicationDurableIdentityUseCases(gateway),
    pairing: const SecureCommunicationDurablePairingUseCases(gateway),
    sessions: SecureCommunicationDurableSessionUseCases(
      gateway,
      revalidate: revalidate,
    ),
    catalog: gateway,
    runtimeAdmitted: runtimeAdmitted,
  );
}
