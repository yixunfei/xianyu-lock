import 'secure_communication_send_record.dart';

final class InMemorySecureCommunicationSendRecordStore
    implements SecureCommunicationSendRecordStore {
  List<SecureCommunicationSendRecord> _records = [];
  @override
  Future<List<SecureCommunicationSendRecord>> list() async =>
      List.unmodifiable(_records);
  @override
  Future<SecureCommunicationSendRecord?> read(String id) async =>
      _records.where((value) => value.logicalOperationId == id).firstOrNull;
  @override
  Future<void> write(SecureCommunicationSendRecord record) async {
    _records = updateCommunicationSendRecords(_records, record);
  }
}
