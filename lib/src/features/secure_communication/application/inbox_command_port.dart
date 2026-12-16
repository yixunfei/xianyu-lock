import '../domain/communication_artifact.dart';
import '../domain/inbox_command.dart';

abstract interface class SecureCommunicationInboxCommandPort {
  Future<SecureCommunicationInboxCommand> prepare(
    SecureCommunicationArtifact artifact,
  );
  Future<void> receive(
    SecureCommunicationArtifact artifact,
    SecureCommunicationInboxCommand command,
  );
  Future<void> recover(
    SecureCommunicationArtifact artifact,
    SecureCommunicationInboxCommand command,
  );
}

/// Invoked only after the inbox completion record is durably committed.
abstract interface class SecureCommunicationInboxConsumptionPort {
  Future<void> consumed(SecureCommunicationInboxCommand command);
}
