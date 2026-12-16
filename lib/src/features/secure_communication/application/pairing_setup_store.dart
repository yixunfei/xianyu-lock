import '../domain/pending_pairing_setup.dart';
import 'durable_identity_ports.dart';

abstract interface class SecureCommunicationPairingSetupStore {
  SecureCommunicationPendingPairingSetup? read({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
  });

  void save({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
    required SecureCommunicationPendingPairingSetup value,
  });

  void clear({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
    required SecureCommunicationPendingPairingSetup expected,
  });
}
