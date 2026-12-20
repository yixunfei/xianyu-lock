import '../../../i18n/app_i18n.dart';

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path/path.dart' as path;

import '../../../features/secure_communication/application/durable_identity_ports.dart';
import '../../../features/secure_communication/application/durable_pairing_ports.dart';
import '../../../features/secure_communication/application/durable_workflow_controller.dart';
import '../../../features/secure_communication/application/identity_use_cases.dart';
import '../../../features/secure_communication/application/pairing_setup_store.dart';
import '../../../features/secure_communication/domain/secure_time_slot.dart';
import '../../../features/secure_communication/domain/pending_pairing_setup.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_native.dart';
import '../../../features/secure_communication/infrastructure/native/secure_communication_pairing_setup.dart';
import '../../../services/toolbox_secure_secret.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../features/secure_communication/communication_artifacts.dart';
import 'secure_communication_artifact_io.dart';

abstract class SecureCommunicationDurableState<T extends StatefulWidget>
    extends State<T> {
  final native = const SecureCommunicationNativeGateway();
  late final ToolboxSecureSecretService secrets;
  late final SecureCommunicationArtifactIo artifacts;
  late SecureCommunicationDurableWorkflowController workflow;
  SecureCommunicationDurableIdentityHandle? identity;
  CommunicationIdentityHandle? portableIdentity;
  bool ownsIdentity = false;
  PrivateInvitationHandle? localPrivate;
  SecureCommunicationPendingPairingSetup? pendingSetup;
  SecureCommunicationDurableInvitationHandle? localInvitation;
  SecureCommunicationDurableInvitationHandle? peerInvitation;
  SecureCommunicationDurableAdmissionHandle? admission;
  final List<SecureCommunicationDurableAdmissionHandle> retainedAdmissions = [];
  Uint8List? generation;
  int role = 1;
  String? sessionKey;
  String? storageRoot;
  SecureCommunicationArtifact? outgoing;
  bool outgoingTransferred = false;
  SecureCommunicationPublicIdentity? importedPublicIdentity;
  final Map<
    String,
    ({
      SecureCommunicationArtifact? outgoing,
      bool outgoingTransferred,
      int phase,
      int epoch,
    })
  >
  _sessionViews = {};
  CommunicationOperationCompletion completion =
      CommunicationOperationCompletion.completed;
  int epoch = 0;
  int phase = 0;
  bool get available;
  AppI18n get communicationI18n {
    if (!mounted) throw CommunicationOperationIssue.cancelled;
    return AppI18n(Localizations.localeOf(context).languageCode);
  }

  String communicationText(String key) =>
      communicationI18n.t('toolbox.crypto.secure_communication.$key');

  Future<Directory> Function() get supportDirectory;
  Future<void> importInvitation(SecureCommunicationArtifact artifact);
  Future<void> receiveArtifact(
    SecureCommunicationArtifact artifact, {
    VoidCallback? beforeDispatch,
  });
  CommunicationArtifactReceiver get receiver;

  Future<void> receiveExchangePayload(
    SecureCommunicationExchangePayload payload,
  ) async {
    if (payload.kind == SecureCommunicationExchangeKind.artifact) {
      await receiver.accept(payload.artifact);
      return;
    }
    throw const FormatException(
      'This communication surface cannot import the payload.',
    );
  }

  SecureCommunicationPairingSetupStore get pairingSetupStore =>
      const SecureCommunicationNativePairingSetupStore();
  int slot() => SecureTimeSlot.now();
  Future<void> revalidateRuntime();
  Future<void> requireLocalPreparation();

  /// Rebinds channel transports to the current trusted admission. Subclasses
  /// that own a channel session install the admitted adapters here; the default
  /// keeps every network route closed.
  Future<void> applyAdmittedTransports() async {}

  SecureCommunicationDurableAdmissionHandle? get transportAdmission {
    final key = sessionKey;
    return key == null ? admission : workflow.admissionForSession(key);
  }

  Future<void> activateSession(String key) async {
    selectSession(key);
    await applyAdmittedTransports();
  }

  Future<void> requireAvailable() async {
    await revalidateRuntime();
    if (!available) throw StateError('Communication unavailable.');
  }

  SecureCommunicationDurablePairingUseCases get pairing => workflow.pairing;

  String get databasePath => databasePathFor(generation!);

  String databasePathFor(Uint8List value) =>
      path.join(storageRoot!, 'session-${base64Url.encode(value)}.db');

  bool get hasCurrentInvitation => localInvitation != null && hasCurrentPairing;

  bool get hasCurrentPeerInvitation =>
      peerInvitation != null && hasCurrentPairing;

  bool get hasCurrentPairing =>
      pendingSetup != null &&
      generation != null &&
      pendingSetup!.role == role &&
      base64Url.encode(pendingSetup!.generation) ==
          base64Url.encode(generation!);

  void selectSession(String key) {
    final selectedRole = workflow.roleForSession(key).nativeId;
    saveCurrentView();
    sessionKey = key;
    generation = base64Url.decode(key);
    role = selectedRole;
    restoreCurrentView();
  }

  void saveCurrentView() {
    if (generation != null) {
      _sessionViews[base64Url.encode(generation!)] = (
        outgoing: outgoing,
        outgoingTransferred: outgoingTransferred,
        phase: phase,
        epoch: epoch,
      );
    }
  }

  void restoreCurrentView() {
    final saved = generation == null
        ? null
        : _sessionViews[base64Url.encode(generation!)];
    outgoing = saved?.outgoing;
    outgoingTransferred = saved?.outgoingTransferred ?? false;
    phase = saved?.phase ?? 0;
    epoch = saved?.epoch ?? 0;
  }

  /// Replaces the current transferable artifact and resets its transfer mark.
  /// A transferred artifact no longer blocks automatic epoch maintenance.
  void setOutgoing(SecureCommunicationArtifact? value) {
    outgoing = value;
    outgoingTransferred = false;
  }

  void forgetUnattachedPairingView(Uint8List value) {
    final key = base64Url.encode(value);
    if (!workflow.sessionKeys.contains(key)) _sessionViews.remove(key);
  }

  void releasePairingHandles() {
    final setup = pendingSetup;
    if (admission != null &&
        setup != null &&
        workflow.sessionKeys.contains(base64Url.encode(setup.generation))) {
      retainedAdmissions.add(admission!);
    } else {
      admission?.dispose();
    }
    localPrivate?.dispose();
    localInvitation?.dispose();
    peerInvitation?.dispose();
    localPrivate = null;
    localInvitation = null;
    peerInvitation = null;
    admission = null;
  }

  Future<CryptoNativeCredentialHandle?> prompt(
    String title, {
    bool message = false,
  }) async {
    await requireAvailable();
    final result = await secrets.promptCredential(
      ToolboxSecureSecretPrompt(
        title: title,
        message: '',
        confirmLabel: communicationI18n.t(
          'toolbox.crypto.password_vault.v1_native_confirm',
        ),
        cancelLabel: communicationI18n.t('toolbox.crypto.public_space.cancel'),
        invalidLabel: communicationI18n.t(
          'toolbox.crypto.secure_communication.durable_state.invalid_input',
        ),
        maximumUtf8Bytes: message ? 65536 : 64,
      ),
    );
    final credential = result.credential;
    try {
      await requireAvailable();
    } on Object {
      credential?.dispose();
      throw StateError('Communication revoked.');
    }
    return credential;
  }
}
