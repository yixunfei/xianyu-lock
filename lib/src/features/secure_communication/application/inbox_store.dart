import '../domain/inbox_record.dart';

abstract interface class SecureCommunicationInboxStore {
  Future<List<SecureCommunicationInboxRecord>> list();

  /// Publishes one transition; stale state, duplicate objects and lost barriers fail closed.
  Future<void> write(SecureCommunicationInboxRecord record);
  Future<void> compact();
}
