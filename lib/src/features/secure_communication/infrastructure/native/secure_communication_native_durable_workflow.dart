import 'dart:convert';
import 'dart:ffi';
import 'dart:isolate';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../application/durable_job_ports.dart';
import '../../application/durable_workflow_ports.dart';
import '../../application/identity_use_cases.dart';
import 'secure_communication_native_models.dart';
import 'secure_communication_native_durable_identity.dart';
import 'secure_communication_native_workflow_bindings.dart';

mixin SecureCommunicationNativeDurableWorkflowMixin
    implements SecureCommunicationDurableWorkflowGateway {
  bool get durablePairingSupported;
  @override
  bool get durableWorkflowSupported => durablePairingSupported;

  @override
  Future<List<SecureCommunicationDurableWorkflowEntry>> readWorkflows({
    required CommunicationIdentityHandle identity,
  }) async {
    if (!durableWorkflowSupported) {
      throw StateError('Durable workflow is unavailable.');
    }
    return withNativeDurableIdentityLease(identity, _readInWorker);
  }

  static Future<List<SecureCommunicationDurableWorkflowEntry>> _readInWorker(
    int handle,
  ) => Isolate.run(
    () => _read(handle),
    debugName: 'communication-workflow-read',
  );

  static List<SecureCommunicationDurableWorkflowEntry> _read(int handle) {
    final request = calloc<CvtDurableWorkflowReadRequestV1>();
    final result = calloc<CvtDurableWorkflowReadResultV1>();
    try {
      request.ref.header
        ..structSize = sizeOf<CvtDurableWorkflowReadRequestV1>()
        ..abiVersion = 1;
      request.ref.identityHandle = handle;
      result.ref.header
        ..structSize = sizeOf<CvtDurableWorkflowReadResultV1>()
        ..abiVersion = 1;
      final entries = <SecureCommunicationDurableWorkflowEntry>[];
      for (var index = 0; index <= 32; index++) {
        request.ref.index = index;
        final code = cvtDurableWorkflowRead(request, result);
        if (code != 0) {
          throw SecureCommunicationNativeException(
            operation: 'durable_workflow_read',
            code: code,
          );
        }
        final value = result.ref;
        _validate(value, request.ref.expectedGeneration);
        request.ref.expectedGeneration = value.identityGeneration;
        if (value.found == 0) {
          return List.unmodifiable(entries);
        }
        entries.add(_entry(value));
      }
      throw StateError('Workflow catalog exceeds its bound.');
    } finally {
      calloc.free(request);
      calloc.free(result);
    }
  }

  static void _validate(CvtDurableWorkflowReadResultV1 value, int expected) {
    if (value.header.structSize != sizeOf<CvtDurableWorkflowReadResultV1>() ||
        value.header.abiVersion != 1 ||
        value.header.reserved != 0 ||
        value.aborted > 1 ||
        (value.aborted == 1 && value.completed == 1) ||
        value.identityGeneration <= 0 ||
        (expected != 0 && value.identityGeneration != expected) ||
        value.found > 1 ||
        value.completed > 1 ||
        value.databasePathLength > 4096) {
      throw StateError('Invalid workflow catalog result.');
    }
  }

  static SecureCommunicationDurableWorkflowEntry _entry(
    CvtDurableWorkflowReadResultV1 value,
  ) => SecureCommunicationDurableWorkflowEntry(
    conversationGeneration: _bytes(value.conversationGeneration, 16),
    admissionId: _bytes(value.admissionId, 16),
    commandId: _bytes(value.commandId, 16),
    operation: SecureCommunicationDurableJobOperation.fromNative(
      value.operation,
    ),
    role: SecureCommunicationDurableJobRole.fromNative(value.role),
    databasePath: utf8.decode(
      _bytes(value.databasePath, value.databasePathLength),
    ),
    completed: value.completed == 1,
    aborted: value.aborted == 1,
  );

  static Uint8List _bytes(Array<Uint8> bytes, int length) =>
      Uint8List.fromList(List.generate(length, (index) => bytes[index]));
}
