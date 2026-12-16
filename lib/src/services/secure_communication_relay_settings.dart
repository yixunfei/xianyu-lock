import 'dart:typed_data';

import '../features/secure_communication/application/durable_pairing_ports.dart';
import '../features/secure_communication/domain/relay_authorization.dart';
import 'secure_communication_mailbox_settings.dart';

/// Session facts must come from the selected native admission, never the grant.
final class SecureCommunicationRelaySettings {
  const SecureCommunicationRelaySettings._(this.mailbox, this.authorization);
  factory SecureCommunicationRelaySettings.parse({
    required String endpoint,
    required String certificatePem,
    required String credentials,
    required SecureCommunicationDurableAdmissionHandle admission,
    required Uint8List generation,
  }) {
    final authorization = RelayAuthorization.decode(credentials);
    final facts = admission.facts;
    if (facts.kind != SecureCommunicationDurablePairingKind.admission ||
        !authorization.matchesScope(
          binding: facts.bindingDigest,
          conversation: generation,
        )) {
      throw const FormatException('Relay grant belongs to another session.');
    }
    final settings = SecureCommunicationMailboxSettings.parse(
      endpoint: endpoint,
      certificatePem: certificatePem,
      routeTag: authorization.route,
      objectBytes: '${authorization.objectBytes}',
    );
    if (settings.capability.endpoint.path != '/relay/v1/objects') {
      throw const FormatException('Invalid authorized relay endpoint.');
    }
    return SecureCommunicationRelaySettings._(settings, authorization);
  }
  final SecureCommunicationMailboxSettings mailbox;
  final RelayAuthorization authorization;
  @override
  String toString() => 'SecureCommunicationRelaySettings(<redacted>)';
}
