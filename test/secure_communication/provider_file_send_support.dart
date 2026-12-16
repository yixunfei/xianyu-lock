import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/secure_communication_recorded_file_save.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';

export 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';

const providerCommitted = ToolboxPickerSaveResult(
  outcome: ToolboxPickerSaveOutcome.committed,
  displayedName: 'message.cvtcomm',
  platformCopyIrrevocable: true,
);
const providerCancelled = ToolboxPickerSaveResult(
  outcome: ToolboxPickerSaveOutcome.cancelledBeforeCommit,
  displayedName: null,
  platformCopyIrrevocable: false,
);
const providerIndeterminate = ToolboxPickerSaveResult(
  outcome: ToolboxPickerSaveOutcome.indeterminate,
  displayedName: null,
  platformCopyIrrevocable: true,
);

final class ProviderFileOperation
    implements SecureCommunicationFileSaveOperation {
  ProviderFileOperation({this.write, this.abort});
  final Future<ToolboxPickerSaveResult> Function(Uint8List, bool Function())?
  write;
  final Future<void> Function()? abort;
  int calls = 0;
  int cancellations = 0;
  Uint8List? bytes;
  @override
  Future<ToolboxPickerSaveResult> save(
    Uint8List input, {
    required bool Function() isCurrent,
    Future<void> Function()? revalidate,
  }) async {
    calls++;
    bytes = Uint8List.fromList(input);
    return await write?.call(input, isCurrent) ?? providerCommitted;
  }

  @override
  Future<void> cancel() async {
    cancellations++;
    await abort?.call();
  }
}

final class ProviderRecordStore implements SecureCommunicationSendRecordStore {
  final inner = InMemorySecureCommunicationSendRecordStore();
  Future<void> Function(SecureCommunicationSendRecord)? beforeWrite;

  @override
  Future<void> write(SecureCommunicationSendRecord record) async {
    await beforeWrite?.call(record);
    await inner.write(record);
  }

  @override
  Future<List<SecureCommunicationSendRecord>> list() => inner.list();
  @override
  Future<SecureCommunicationSendRecord?> read(String logicalOperationId) =>
      inner.read(logicalOperationId);
}
