import 'dart:io';
import 'dart:convert';
import 'dart:typed_data';

import 'send_origin_support.dart';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/send_origin.dart';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_identity_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_job_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_session_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_workflow_controller.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_workflow_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/pairing_setup_store.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/protected_message_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/pending_pairing_setup.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_durable_state.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_message_actions.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_pairing_actions.dart';
import 'package:flutter/material.dart';

import 'support.dart';

Uint8List flowBytes(int length, int value) =>
    Uint8List.fromList(List.filled(length, value));

class ProductFlowHarness extends StatefulWidget {
  const ProductFlowHarness(this.fixture, {super.key});
  final ProductFlowFixture fixture;
  @override
  State<ProductFlowHarness> createState() => ProductFlowState();
}

class ProductFlowState
    extends SecureCommunicationDurableState<ProductFlowHarness>
    with
        SecureCommunicationPairingActions<ProductFlowHarness>,
        SecureCommunicationMessageActions<ProductFlowHarness> {
  bool admitted = true;
  bool approveReset = true;
  bool showResetDialog = false;
  PublicContactCardCatalogGateway? resetCatalog;
  @override
  PublicContactCardCatalogGateway? get publicContactCardCatalogForReset =>
      resetCatalog;
  int publications = 0;
  final appliedTransportAdmissions =
      <SecureCommunicationDurableAdmissionHandle?>[];
  Future<void> Function()? revalidation;
  ProtectedMessageSurfacePort surface = TestProtectedSurface();
  @override
  bool get available => mounted && admitted;
  @override
  Future<Directory> Function() get supportDirectory =>
      () async => Directory('/unused-product-flow');
  @override
  SecureCommunicationPairingSetupStore get pairingSetupStore => widget.fixture;
  @override
  ProtectedMessageSurfacePort get protectedSurface => surface;
  @override
  int slot() => 12;
  @override
  Future<void> revalidateRuntime() async => revalidation?.call();
  @override
  Future<void> requireLocalPreparation() async => requireAvailable();
  @override
  Future<void> applyAdmittedTransports() async {
    appliedTransportAdmissions.add(transportAdmission);
  }

  @override
  Future<bool> confirmPairingReset(
    SecureCommunicationPendingPairingSetup? saved,
  ) async => showResetDialog ? super.confirmPairingReset(saved) : approveReset;
  @override
  Future<void> createLocalInvitation() async {
    publications++;
    final invitation = FlowInvitation(3);
    savePendingPairing(local: invitation);
    localInvitation = invitation;
  }

  @override
  void initState() {
    super.initState();
    workflow = widget.fixture.controller(() => available);
    identity = widget.fixture.identity;
    storageRoot = '/unused-product-flow';
  }

  Future<String> attach(int id, {int role = 1}) =>
      workflow.attach(widget.fixture.binding(id, role: role));

  @override
  Widget build(BuildContext context) => const SizedBox();

  @override
  void dispose() {
    workflow.dispose();
    localInvitation?.dispose();
    peerInvitation?.dispose();
    admission?.dispose();
    for (final retained in retainedAdmissions) {
      retained.dispose();
    }
    if (ownsIdentity) identity?.dispose();
    super.dispose();
  }
}

class ProductFlowFixture
    implements
        SecureCommunicationPairingSetupStore,
        SecureCommunicationDurablePairingGateway,
        SecureCommunicationDurableIdentityGateway,
        SecureCommunicationDurableWorkflowGateway,
        SecureCommunicationDurableJobGateway {
  final identity = FlowIdentity();
  final trusted = FlowAdmission();
  final sessionAdmissions = <int, FlowAdmission>{};
  SecureCommunicationPendingPairingSetup? setup;
  bool rejectSave = false;
  bool rejectSnapshot = false;
  bool rejectPeerRecovery = false;
  bool rejectCatalog = false;
  int phase = 3;
  int epoch = 1;
  bool updateDue = false;
  int invitationRecoveries = 0;
  final List<FlowInvitation> openedInvitations = [];
  final List<SecureCommunicationDurableWorkflowEntry> entries = [];
  final List<SecureCommunicationDurableJobRequest> requests = [];
  SecureCommunicationDurableJobResult? nextResult;
  void Function(SecureCommunicationDurableJobRequest)? onRequest;
  Uint8List? outboxHistory;

  SecureCommunicationDurableSessionBinding binding(int id, {int role = 1}) =>
      SecureCommunicationDurableSessionBinding(
        localIdentity: identity,
        admission: sessionAdmissions[id] ?? trusted,
        databasePath: '/unused-product-flow/session-$id.db',
        conversationGeneration: flowBytes(16, id),
        role: SecureCommunicationDurableJobRole.fromNative(role),
      );

  SecureCommunicationDurableWorkflowController controller(
    bool Function() available,
  ) => SecureCommunicationDurableWorkflowController(
    identities: SecureCommunicationDurableIdentityUseCases(this),
    pairing: SecureCommunicationDurablePairingUseCases(this),
    sessions: SecureCommunicationDurableSessionUseCases(this),
    catalog: this,
    runtimeAdmitted: available,
  );

  @override
  bool get durablePairingSupported => true;
  @override
  bool get durableIdentitySupported => true;
  @override
  bool get durableWorkflowSupported => true;
  @override
  bool get durableJobsSupported => true;

  @override
  SecureCommunicationDurableIdentityHandle recoverDurableIdentity({
    required String directoryPath,
  }) => identity;

  @override
  SecureCommunicationPendingPairingSetup? read({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
  }) => setup;

  @override
  void save({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
    required SecureCommunicationPendingPairingSetup value,
  }) {
    if (rejectSave) throw StateError('Storage unavailable');
    setup = value;
  }

  @override
  void clear({
    required SecureCommunicationDurableIdentityHandle identity,
    required int slot,
    required SecureCommunicationPendingPairingSetup expected,
  }) {
    if (!identical(setup, expected)) throw StateError('Setup changed');
    setup = null;
  }

  @override
  Future<List<SecureCommunicationDurableWorkflowEntry>> readWorkflows({
    required CommunicationIdentityHandle identity,
  }) async => rejectCatalog
      ? (throw StateError('Catalog unavailable'))
      : List.of(entries);

  @override
  SecureCommunicationDurableInvitationHandle recoverInvitation({
    required CommunicationIdentityHandle identity,
    required Uint8List invitationId,
    required int currentSlot,
  }) {
    invitationRecoveries++;
    if (rejectPeerRecovery && invitationId.first == 4) {
      throw StateError('Peer invitation unavailable');
    }
    final value = FlowInvitation(invitationId.first);
    openedInvitations.add(value);
    return value;
  }

  @override
  SecureCommunicationDurableAdmissionHandle recoverAdmission({
    required CommunicationIdentityHandle identity,
    required Uint8List admissionId,
    required int currentSlot,
  }) => trusted;

  @override
  SecureCommunicationDurableJob start(
    SecureCommunicationDurableJobRequest request,
  ) {
    requests.add(request);
    onRequest?.call(request);
    if (request.operation ==
        SecureCommunicationDurableJobOperation.outboxList) {
      return FlowJob(
        flowResult(
          request.operation,
          wire: outboxHistory ?? (throw StateError('History unavailable')),
        ),
      );
    }
    if (request.operation ==
        SecureCommunicationDurableJobOperation.snapshotExport) {
      if (rejectSnapshot) throw StateError('Snapshot unavailable');
      return FlowJob(
        flowResult(
          request.operation,
          phase: phase,
          epoch: epoch,
          updateDue: updateDue,
        ),
      );
    }
    if (request.operation.journalsResult) {
      entries.removeWhere(
        (entry) =>
            entry.key == base64Url.encode(request.conversationGeneration),
      );
      entries.add(
        SecureCommunicationDurableWorkflowEntry(
          conversationGeneration: request.conversationGeneration,
          admissionId: request.admission!.facts.admissionId,
          commandId: request.commandId,
          operation: request.operation,
          role: request.role,
          databasePath: request.databasePath,
          completed: true,
          aborted: false,
        ),
      );
    }
    final result =
        nextResult ?? (throw StateError('Missing product-flow result'));
    nextResult = null;
    return FlowJob(result);
  }

  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw StateError('Unexpected fixture call: ${invocation.memberName}');
}

SecureCommunicationDurableJobResult flowResult(
  SecureCommunicationDurableJobOperation operation, {
  SecureCommunicationDurableJobOperation? originalOperation,
  List<int> wire = const [],
  int phase = 0,
  int epoch = 0,
  ProtectedMessageHandle? message,
  SecureCommunicationSendOrigin? sendOrigin,
  int? role,
  bool includeOrigin = true,
  bool updateDue = false,
}) => SecureCommunicationDurableJobResult(
  operation: operation,
  resultFlags:
      _resultFlags(originalOperation ?? operation) |
      (updateDue ? SecureCommunicationDurableJobResultFlag.updateDue : 0),
  output: operation == SecureCommunicationDurableJobOperation.snapshotExport
      ? flowBytes(128, 1)
      : Uint8List.fromList(wire),
  receipt: flowBytes(48, 1),
  primaryObjectId: flowBytes(32, 2),
  secondaryObjectId: Uint8List(32),
  protocolDigest: Uint8List(32),
  keyPackageReference: Uint8List(32),
  epoch: epoch,
  sessionPhase: phase,
  protectedMessage: message,
  sendOrigin:
      sendOrigin ??
      (includeOrigin &&
              wire.isNotEmpty &&
              SecureCommunicationSendOrigin.kinds.containsKey(
                (originalOperation ?? operation).nativeId,
              )
          ? originFixture(
              wire: Uint8List.fromList(wire),
              operation: (originalOperation ?? operation).nativeId,
              generation: 9,
              role:
                  role ??
                  ([3, 8].contains((originalOperation ?? operation).nativeId)
                      ? 2
                      : 1),
            )
          : null),
);

int _resultFlags(SecureCommunicationDurableJobOperation operation) {
  const flags = SecureCommunicationDurableJobResultFlag.hasReceipt;
  const primary = SecureCommunicationDurableJobResultFlag.hasPrimaryObjectId;
  const secondary =
      SecureCommunicationDurableJobResultFlag.hasSecondaryObjectId;
  const wire = SecureCommunicationDurableJobResultFlag.hasWire;
  const epoch = SecureCommunicationDurableJobResultFlag.hasEpoch;
  return flags |
      switch (operation) {
        SecureCommunicationDurableJobOperation.outboxList =>
          SecureCommunicationDurableJobResultFlag.hasOutboxHistory,
        SecureCommunicationDurableJobOperation.initiatorBootstrap ||
        SecureCommunicationDurableJobOperation.commitPrepare =>
          primary |
              wire |
              epoch |
              SecureCommunicationDurableJobResultFlag.hasProtocolDigest,
        SecureCommunicationDurableJobOperation.recipientJoin =>
          primary | secondary | wire,
        SecureCommunicationDurableJobOperation.commitReceive =>
          primary | secondary | wire | epoch,
        SecureCommunicationDurableJobOperation.applicationSend ||
        SecureCommunicationDurableJobOperation.updateRequestSend ||
        SecureCommunicationDurableJobOperation.outboxRead => primary | wire,
        SecureCommunicationDurableJobOperation.applicationReceive =>
          primary | SecureCommunicationDurableJobResultFlag.hasProtectedMessage,
        SecureCommunicationDurableJobOperation.initiatorBootstrapAck ||
        SecureCommunicationDurableJobOperation.commitAck => primary,
        SecureCommunicationDurableJobOperation.updateRequestReceive =>
          primary |
              secondary |
              wire |
              epoch |
              SecureCommunicationDurableJobResultFlag.hasProtocolDigest,
        SecureCommunicationDurableJobOperation.snapshotExport =>
          wire |
              epoch |
              SecureCommunicationDurableJobResultFlag.hasSessionPhase |
              SecureCommunicationDurableJobResultFlag.isRecoveryToken,
        SecureCommunicationDurableJobOperation.snapshotRestore =>
          epoch | SecureCommunicationDurableJobResultFlag.hasSessionPhase,
        _ => throw StateError('Unsupported flow fixture operation'),
      };
}

class FlowJob implements SecureCommunicationDurableJob {
  FlowJob(this.result);
  final SecureCommunicationDurableJobResult result;
  @override
  SecureCommunicationDurableJobSnapshot poll() =>
      SecureCommunicationDurableJobSnapshot(
        operation: result.operation,
        status: SecureCommunicationDurableJobStatus.succeeded,
        phase: SecureCommunicationDurableJobPhase.complete,
        errorCode: 0,
        resultFlags: result.resultFlags,
        resultBytes: result.output.length,
        commitOutcome: SecureCommunicationCommitOutcome.committed,
      );
  @override
  SecureCommunicationDurableJobResult takeResult() => result;
  @override
  SecureCommunicationDurableJobCancellation cancel() =>
      SecureCommunicationDurableJobCancellation.terminal;
  @override
  void dispose() {}
}

class FlowIdentity implements SecureCommunicationDurableIdentityHandle {
  bool disposed = false;
  @override
  SecureCommunicationDurableIdentityFacts get facts =>
      SecureCommunicationDurableIdentityFacts.fromNative(
        recoveryGeneration: 1,
        certificateSerial: 1,
        rootPublicKey: flowBytes(32, 1),
        mlsLeafSignaturePublicKey: flowBytes(32, 2),
        certificateHash: flowBytes(32, 3),
      );
  @override
  void dispose() => disposed = true;
  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw StateError('Unexpected identity call: ${invocation.memberName}');
}

class FlowAdmission implements SecureCommunicationDurableAdmissionHandle {
  bool disposed = false;
  @override
  SecureCommunicationDurablePairingFacts get facts =>
      flowPairingFacts(2, admission: true);
  @override
  void dispose() => disposed = true;
}

class FlowInvitation implements SecureCommunicationDurableInvitationHandle {
  FlowInvitation(this.id);
  final int id;
  bool disposed = false;
  @override
  SecureCommunicationDurablePairingFacts get facts => flowPairingFacts(id);
  @override
  void dispose() => disposed = true;
}

SecureCommunicationDurablePairingFacts flowPairingFacts(
  int id, {
  bool admission = false,
}) => SecureCommunicationDurablePairingFacts.fromNative(
  identityGeneration: 1,
  certificateSerial: 1,
  invitationId: flowBytes(16, id),
  invitationDigest: flowBytes(32, 8),
  admissionId: admission ? flowBytes(16, 2) : Uint8List(16),
  keyPackageReference: flowBytes(32, 3),
  keyPackageHash: flowBytes(32, 4),
  rootPublicKey: flowBytes(32, 5),
  certificateHash: flowBytes(32, 6),
  mlsLeafSignaturePublicKey: flowBytes(32, 7),
  bindingDigest: admission ? flowBytes(32, 9) : Uint8List(32),
  suiteId: 0x0003,
  trustMethod: admission ? 1 : 0,
  handleKind: admission ? 2 : 1,
  verificationFlags: admission ? 63 : 15,
);
