import 'durable_pairing_ports.dart';

abstract interface class SecureCommunicationNativePairingCeremony {
  Future<SecureCommunicationPairingConfirmation> confirm({
    required SecureCommunicationDurableInvitationHandle localInvitation,
    required SecureCommunicationDurableInvitationHandle peerInvitation,
    required int Function() currentSlot,
  });
}
