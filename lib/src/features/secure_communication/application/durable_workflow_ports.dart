import 'dart:convert';
import 'dart:typed_data';

import 'durable_job_ports.dart';
import 'identity_use_cases.dart';

/// Public restart metadata. Handles, plaintext and keyed request digests are
/// never persisted by Dart or returned by this catalog.
final class SecureCommunicationDurableWorkflowEntry {
  SecureCommunicationDurableWorkflowEntry({
    required Uint8List conversationGeneration,
    required Uint8List admissionId,
    required Uint8List commandId,
    required this.operation,
    required this.role,
    required this.databasePath,
    required this.completed,
    required this.aborted,
  }) : _conversation = _id(conversationGeneration),
       _admission = _id(admissionId),
       _command = _id(commandId) {
    if ((completed && aborted) ||
        !operation.journalsResult ||
        databasePath.isEmpty ||
        databasePath.contains('\u0000') ||
        utf8.encode(databasePath).length > 4096) {
      throw ArgumentError('Invalid workflow metadata.');
    }
  }

  final Uint8List _conversation;
  final Uint8List _admission;
  final Uint8List _command;
  final SecureCommunicationDurableJobOperation operation;
  final SecureCommunicationDurableJobRole role;
  final String databasePath;
  final bool completed;
  final bool aborted;
  Uint8List get conversationGeneration => Uint8List.fromList(_conversation);
  Uint8List get admissionId => Uint8List.fromList(_admission);
  Uint8List get commandId => Uint8List.fromList(_command);
  String get key => base64Url.encode(_conversation);

  static Uint8List _id(Uint8List value) {
    if (value.length != 16 || value.every((byte) => byte == 0)) {
      throw ArgumentError(
        'Workflow identifiers must be nonzero 16-byte values.',
      );
    }
    return Uint8List.fromList(value);
  }
}

abstract interface class SecureCommunicationDurableWorkflowGateway {
  bool get durableWorkflowSupported;

  /// A bounded snapshot at one authenticated identity generation. A concurrent
  /// catalog change aborts enumeration; partial lists must never be published.
  Future<List<SecureCommunicationDurableWorkflowEntry>> readWorkflows({
    required CommunicationIdentityHandle identity,
  });
}
