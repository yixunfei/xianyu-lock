import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_command.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/inbox_command_port.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/inbox_catalog_port.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/send_catalog_port.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_native_inbox_store.dart';

final class InboxCatalogFixture implements SecureCommunicationInboxCatalogPort {
  SecureCommunicationStoredCatalog snapshot = SecureCommunicationStoredCatalog(
    generation: 0,
    bytes: Uint8List(0),
  );
  Object? readError;
  Future<void> Function(int)? beforeWrite;
  void Function(int)? afterWrite;
  int writes = 0;
  String? directory;

  @override
  Future<SecureCommunicationStoredCatalog> read(String directory) async {
    this.directory = directory;
    if (readError != null) throw readError!;
    return snapshot;
  }

  @override
  Future<int> compareAndWrite({
    required String directory,
    required int expectedGeneration,
    required Uint8List bytes,
  }) async {
    final number = ++writes;
    await beforeWrite?.call(number);
    if (snapshot.generation != expectedGeneration) {
      throw StateError('Stale inbox CAS');
    }
    snapshot = SecureCommunicationStoredCatalog(
      generation: expectedGeneration + 3,
      bytes: bytes,
    );
    afterWrite?.call(number);
    return snapshot.generation;
  }
}

int _sequence = 0;

SecureCommunicationInboxCommand inboxCommand(
  SecureCommunicationArtifact artifact, {
  int id = 3,
}) => SecureCommunicationInboxCommand(
  id: Uint8List.fromList(List.filled(16, id)),
  admissionId: Uint8List.fromList(List.filled(16, 4)),
  identityHash: Uint8List.fromList(List.filled(32, 5)),
  generation: artifact.generation,
  wireDigest: Uint8List.fromList(sha256.convert(artifact.bytes).bytes),
  role: artifact.senderRole == 1 ? 2 : 1,
  operation: SecureCommunicationInboxCommand.operations[artifact.kind]!,
);

final class InboxCommandsFixture
    implements SecureCommunicationInboxCommandPort {
  InboxCommandsFixture({this.onReceive, this.onRecover, this.onPrepare});
  final Future<void> Function(SecureCommunicationArtifact)? onReceive;
  final Future<void> Function(
    SecureCommunicationArtifact,
    SecureCommunicationInboxCommand,
  )?
  onRecover;
  final Future<void> Function()? onPrepare;
  int received = 0;
  int recovered = 0;
  SecureCommunicationInboxCommand? lastCommand;
  @override
  Future<SecureCommunicationInboxCommand> prepare(
    SecureCommunicationArtifact artifact,
  ) async {
    await onPrepare?.call();
    return inboxCommand(artifact);
  }

  @override
  Future<void> receive(
    SecureCommunicationArtifact artifact,
    SecureCommunicationInboxCommand command,
  ) async {
    received++;
    lastCommand = command;
    await onReceive?.call(artifact);
  }

  @override
  Future<void> recover(
    SecureCommunicationArtifact artifact,
    SecureCommunicationInboxCommand command,
  ) async {
    recovered++;
    lastCommand = command;
    if (onRecover == null) throw StateError('No committed result');
    await onRecover!(artifact, command);
  }
}

NativeSecureCommunicationInboxStore inboxStore([
  InboxCatalogFixture? catalog,
  String? directory,
]) => NativeSecureCommunicationInboxStore(
  directory ?? '${Directory.systemTemp.path}/cvt-inbox-fixture-${_sequence++}',
  catalog: catalog ?? InboxCatalogFixture(),
);
