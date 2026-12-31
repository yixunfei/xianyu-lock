// ignore_for_file: prefer_initializing_formals

import 'dart:async';

import '../features/secure_communication/application/communication_operation_result.dart';
import '../features/secure_communication/application/inbox_store.dart';
import '../features/secure_communication/application/public_card_invitation_reception.dart';
import '../features/secure_communication/application/public_contact_card_catalog.dart';
import '../features/secure_communication/application/public_contact_card_ingress.dart';
import '../features/secure_communication/application/public_contact_card_rate_limit_outcome.dart';
import '../features/secure_communication/application/public_contact_card_rate_limiter.dart';
import '../features/secure_communication/application/inbox_command_port.dart';
import '../features/secure_communication/domain/inbox_record.dart';
import 'secure_communication_durable_reception.dart';
import '../features/secure_communication/domain/send_origin.dart';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:flutter/foundation.dart';

import '../features/secure_communication/application/communication_lan_ports.dart';
import '../features/secure_communication/application/transport_ports.dart';
import '../features/secure_communication/domain/communication_artifact.dart';
import '../features/secure_communication/domain/public_carrier_reference.dart';
import '../features/secure_communication/domain/transport_capability_models.dart';
import '../features/secure_communication/infrastructure/transport/secure_ble_platform_channel.dart';
import '../features/secure_communication/infrastructure/transport/secure_ble_transport.dart';
import '../features/secure_communication/infrastructure/transport/secure_ciphertext_relay.dart';
import '../features/secure_communication/infrastructure/transport/secure_transport_composition.dart';
import '../features/secure_communication/infrastructure/transport/secure_transport_registry.dart';
import '../features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';
import 'secure_communication_channel_task.dart';
import 'secure_communication_mailbox_settings.dart';
import 'secure_communication_relay_settings.dart';
import 'secure_communication_send_record.dart';
import 'secure_communication_public_download.dart';
import 'secure_communication_public_reception.dart';
import 'secure_communication_recorded_send.dart';
import 'secure_communication_recorded_file_save.dart';
import 'toolbox_picker_interaction.dart';

export 'secure_communication_channel_task.dart'
    show SecureCommunicationChannelPhase;

/// Page-scoped channel ownership. Only ciphertext and transport metadata live here.
final class SecureCommunicationChannelSession extends ChangeNotifier {
  SecureCommunicationChannelSession({
    required this.revalidate,
    required this.receive,
    required this.isCurrent,
    this.sendRecordStore,
    this.inboxStore,
    this.prepareDurableReceive,
    this.inboxCommands,
    this.onReceptionProcessingAbandoned,
    this.publicReceptionStore,
    PublicContactCardRateLimiter? publicCardRateLimiter,
    this.direct,
    this.relay,
  }) : mailboxVerifier = pinnedMailboxVerifier,
       publicCardRateLimiter = publicCardRateLimiter;

  @visibleForTesting
  SecureCommunicationChannelSession.withMailboxVerifier({
    required this.revalidate,
    required this.receive,
    required this.isCurrent,
    this.sendRecordStore,
    this.inboxStore,
    this.prepareDurableReceive,
    this.inboxCommands,
    this.onReceptionProcessingAbandoned,
    this.publicReceptionStore,
    PublicContactCardRateLimiter? publicCardRateLimiter,
    required BlindMailboxDeploymentVerifier Function(
      SecureCommunicationMailboxSettings,
    )
    mailboxVerifier,
    this.direct,
    this.relay,
  }) : mailboxVerifier = mailboxVerifier,
       publicCardRateLimiter = publicCardRateLimiter;

  final Future<void> Function() revalidate;
  final Future<void> Function(SecureCommunicationArtifact) receive;
  final bool Function() isCurrent;
  final SecureCommunicationSendRecordStore? sendRecordStore;
  final SecureCommunicationInboxStore? inboxStore;
  final SecureCommunicationInboxCommandPort? inboxCommands;
  final Future<void> Function(SecureCommunicationArtifact)?
  prepareDurableReceive;
  final void Function()? onReceptionProcessingAbandoned;
  final SecureCommunicationInboxStore? publicReceptionStore;
  // F-012 anti-abuse闃茬嚎: checked before any reservation/read; null disables
  // the gate (tests); production passes production defaults.
  final PublicContactCardRateLimiter? publicCardRateLimiter;
  SecureTransportAdapter? direct;
  SecureTransportAdapter? relay;
  ({bool confirmed, DateTime expiresAt})? relayRevocation;
  final BlindMailboxDeploymentVerifier Function(
    SecureCommunicationMailboxSettings,
  )
  mailboxVerifier;
  static BlindMailboxDeploymentVerifier pinnedMailboxVerifier(
    SecureCommunicationMailboxSettings settings,
  ) => BlindMailboxDeploymentVerifier.pinned(
    trustAnchorsPem: [settings.certificatePem],
  );

  /// LAN binding state owned by the session and mutated only through
  /// [SecureCommunicationConfiguredChannel.bindLan].
  CommunicationLanEndpoint? lanEndpoint;
  String? lanPeerCode;
  SecureLanTransportAdapter? lan;
  SecureBleTransportAdapter? ble;
  BlindMailboxHttpAdapter? mailbox;
  SecureTransportAdapter? onlineReturn;
  late final mailboxReception = SecureCommunicationDurableReception(
    store: inboxStore,
    commands: inboxCommands,
    receive: receive,
    prepare: prepareDurableReceive,
    onProcessingAbandoned: onReceptionProcessingAbandoned,
    isCurrent: () => !disposed && isCurrent(),
    onVerifying: () {
      phase = SecureCommunicationChannelPhase.verifying;
      notifyListeners();
    },
  );
  late final publicReception = SecureCommunicationPublicReception(
    isCurrent: () => !disposed && isCurrent(),
    inbox: SecureCommunicationDurableReception(
      store: publicReceptionStore,
      commands: inboxCommands,
      receive: receive,
      prepare: prepareDurableReceive,
      onProcessingAbandoned: onReceptionProcessingAbandoned,
      isCurrent: () => !disposed && isCurrent(),
      onVerifying: () {
        phase = SecureCommunicationChannelPhase.verifying;
        notifyListeners();
      },
    ),
  );
  SecureCommunicationChannelTask? task;
  bool disposed = false;
  bool requiresReopen = false;
  Future<void>? suspending;
  SecureCommunicationChannelPhase phase = SecureCommunicationChannelPhase.idle;
  SecureTransportProgress? progress;
  String? operationId;
  List<SecureTransportCapability> capabilities = _unconfigured();

  bool get busy => task != null || suspending != null;
  bool get canCancel =>
      task != null &&
      phase != SecureCommunicationChannelPhase.verifying &&
      !task!.cancelled;
  bool get mailboxConfigured => mailbox != null;
  bool get pending => mailboxReception.pending;
  bool get pendingMailboxUncertain => mailboxReception.uncertain;
  SecureCommunicationInboxRecord? get pendingMailboxRecord =>
      mailboxReception.record;
  bool get pendingPublic => publicReception.pending;
  bool get pendingPublicUncertain => publicReception.inbox.uncertain;
  SecureCommunicationInboxRecord? get pendingPublicRecord =>
      publicReception.inbox.record;
  int? get mailboxObjectBytes => mailbox?.capabilityConfig.bucketBytes;

  Future<List<SecureCommunicationSendRecord>> listSendRecords() async =>
      List.unmodifiable(await sendRecordStore?.list() ?? const []);

  Future<SecureCommunicationSendRecord?> readSendRecord(
    String logicalOperationId,
  ) async => await sendRecordStore?.read(logicalOperationId);

  void replaceCapability(SecureTransportCapability capability) {
    capabilities = List.unmodifiable([
      for (final value in capabilities)
        value.kind == capability.kind ? capability : value,
    ]);
  }

  void notifyChannelState() => notifyListeners();

  /// Forwards the protected `ChangeNotifier` notification to module extensions
  /// that mutate session state but must not bypass the class boundary.
  void notifyChannelListeners() => notifyListeners();

  static List<SecureTransportCapability> _unconfigured() => List.unmodifiable([
    for (final kind in SecureTransportKind.values)
      if (kind != SecureTransportKind.automatic)
        SecureTransportCapability(
          kind: kind,
          state: SecureCapabilityState.unavailable,
          reasonCode: 'channel_not_configured',
          maxBytes: 0,
        ),
  ]);

  SecureTransportRegistry registryForAdapter({
    SecureTransportAdapter? file,
    SecureTransportAdapter? publicCarrier,
  }) => SecureCommunicationTransportComposition.create(
    direct: direct,
    lan: lan,
    ble: ble,
    relay: relay,
    mailbox: onlineReturn ?? mailbox,
    airGap: file,
    publicCarrier: publicCarrier,
  );

  Future<void> refreshChannels() => _run((channelTask) async {
    final values = await registryForAdapter().capabilities();
    channelTask.check(isCurrent());
    capabilities = values;
  }, completionPhase: SecureCommunicationChannelPhase.idle);

  Future<void> bindAdmittedTransports({
    required SecureTransportAdapter? directAdapter,
    required SecureTransportAdapter? relayAdapter,
  }) => _bindAdmittedTransports(
    directAdapter: directAdapter,
    relayAdapter: relayAdapter,
  );

  Future<void> configureBle(String peer) => _run((task) async {
    final backend = MethodChannelSecureBlePlatformAdapter(peerAddress: peer);
    await backend.requestPermission(receive: false);
    task.check(isCurrent());
    final adapter = SecureBleTransportAdapter(backend: backend);
    await adapter.capability();
    task.check(isCurrent());
    ble = adapter;
    await _refresh(task);
  }, completionPhase: SecureCommunicationChannelPhase.idle);

  /// Explicit per-session configuration; selection/lifecycle changes close it
  /// through the same admitted transport ownership as other relay adapters.
  Future<void> configureCiphertextRelay(
    SecureCommunicationMailboxSettings settings,
  ) => _run(
    (task) async {
      await mailboxReception.restore(task);
      if (pending) throw StateError('Pending reception must be settled.');
      final previous = relay;
      relayRevocation = null;
      relay = null;
      await _closeOwnedTransport(previous);
      task.check(!disposed && isCurrent());
      final verifier = mailboxVerifier(settings);
      task.abort = () async => verifier.close();
      BlindMailboxHttpAdapter? opened;
      try {
        opened = await verifier.verifyAndCreateAdapter(
          capability: settings.capability,
        );
        task.check(!disposed && isCurrent());
        relay = SecureCiphertextRelayAdapter.fromVerifiedMailbox(opened);
        opened = null;
        await _refresh(task);
      } finally {
        verifier.close();
        await opened?.close();
      }
    },
    invalidateOnFailure: true,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );

  Future<void> disconnectMailbox() => _run((task) async {
    await _disconnectMailbox();
    await _refresh(task);
  }, completionPhase: SecureCommunicationChannelPhase.idle);

  Future<void> _refresh(SecureCommunicationChannelTask channelTask) async {
    final values = await registryForAdapter().capabilities();
    channelTask.check(!disposed && isCurrent());
    capabilities = values;
  }

  Future<void> _disconnectMailbox() async {
    final adapter = mailbox;
    final online = onlineReturn;
    mailbox = null;
    onlineReturn = null;
    await _closeOwnedTransport(online);
    replaceCapability(
      const SecureTransportCapability(
        kind: SecureTransportKind.mailbox,
        state: SecureCapabilityState.unavailable,
        reasonCode: 'mailbox_disconnected',
        maxBytes: 0,
      ),
    );
    await adapter?.close();
  }

  Future<void> _closeOwnedTransport(SecureTransportAdapter? adapter) async {
    if (adapter case final SecureTransportClosable closable) {
      await closable.close().timeout(const Duration(seconds: 5));
    }
  }

  Future<void> _closeConfiguredTransports() async {
    final adapters = <SecureTransportAdapter?>{direct, relay};
    direct = null;
    relay = null;
    try {
      await _closeTransports(adapters);
    } on Object {
      requiresReopen = true;
      rethrow;
    }
  }

  Future<void> _closeTransports(
    Iterable<SecureTransportAdapter?> adapters,
  ) async {
    Object? firstError;
    for (final adapter in adapters) {
      try {
        await _closeOwnedTransport(adapter);
      } on Object catch (error) {
        firstError ??= error;
      }
    }
    if (firstError is Object) throw firstError;
  }

  Future<TransportDispatchReceipt> send({
    required SecureCommunicationArtifact artifact,
    required SecureTransportSelection selection,
    String? logicalOperationId,
    SecureFileDeliveryTarget? fileTarget,
    SecurePublicCarrierTransportAdapter? publicCarrier,
  }) => _run((task) async {
    if (artifact.kind == 'snapshot' &&
        selection.kind != SecureTransportKind.airGap) {
      throw const FormatException('Recovery snapshots require a file export.');
    }
    return dispatchSend(
      task: task,
      capsule: OpaqueDeliveryCapsule.ofEncodedArtifact(artifact),
      selection: selection,
      fileTarget: fileTarget,
      publicCarrier: publicCarrier,
      logicalOperationId:
          logicalOperationId ??
          SecureCommunicationRecordedSend.newLogicalOperationId(),
      nativeOrigin: artifact.nativeOrigin,
    );
  });

  Future<TransportDispatchReceipt> resumeSend(
    String logicalOperationId, {
    required SecureTransportSelection selection,
    String? expectedAttemptId,
    SecureFileDeliveryTarget? fileTarget,
  }) => _run((task) async {
    final record = await SecureCommunicationRecordedSend(sendRecordStore)
        .readRetryable(logicalOperationId);
    if (expectedAttemptId != null && record.attemptId != expectedAttemptId) {
      throw StateError('The selected send attempt has changed.');
    }
    return dispatchSend(
      task: task,
      publicCarrier: null,
      capsule: OpaqueDeliveryCapsule(record.capsule),
      selection: selection,
      fileTarget: fileTarget,
      logicalOperationId: record.logicalOperationId,
      attemptNumber: record.attemptNumber + 1,
      nativeOrigin: record.nativeOrigin,
    );
  });

  Future<TransportDispatchReceipt> sendExactThroughRegistry({
    required SecureCommunicationChannelTask channelTask,
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required SecureTransportRegistry registry,
    required Future<void> Function(String) prepare,
    required void Function() started,
  }) async {
    channelTask.check(!disposed && isCurrent());
    StreamSubscription<SecureTransportProgress>? subscription;
    phase = SecureCommunicationChannelPhase.sending;
    channelTask.abort = () async {
      final id = operationId;
      if (id != null) await registry.cancel(id);
    };
    notifyListeners();
    try {
      final receipt = await registry.sendExact(
        capsule: capsule,
        selection: selection,
        totalTimeout: const Duration(seconds: 35),
        idleTimeout: const Duration(seconds: 15),
        isCurrent: () => !channelTask.cancelled && !disposed && isCurrent(),
        beforeOperationStarted: prepare,
        onOperationStarted: (id) {
          started();
          operationId = id;
          subscription = registry.watchProgress(id).listen((value) {
            if (!disposed &&
                identical(task, channelTask) &&
                !channelTask.cancelled) {
              progress = value;
              notifyListeners();
            }
          });
          channelTask.check(!disposed && isCurrent());
        },
      );
      channelTask.committed = true;
      return receipt;
    } finally {
      await subscription?.cancel();
    }
  }

  Future<void> cancel() async {
    final active = task;
    if (active == null) return;
    try {
      await active.cancel();
    } on Object {
      phase = SecureCommunicationChannelPhase.indeterminate;
      requiresReopen = true;
      capabilities = _unconfigured();
      rethrow;
    } finally {
      if (!disposed) notifyListeners();
    }
  }

  Future<T> _run<T>(
    Future<T> Function(SecureCommunicationChannelTask) action, {
    bool invalidateOnFailure = false,
    SecureCommunicationChannelPhase completionPhase =
        SecureCommunicationChannelPhase.accepted,
  }) async {
    if (requiresReopen) throw const SecureTransportIndeterminateException();
    if (disposed || busy) {
      throw StateError('Channel session is closed or busy.');
    }
    final channelTask = task = SecureCommunicationChannelTask();
    phase = SecureCommunicationChannelPhase.checking;
    progress = null;
    operationId = null;
    notifyListeners();
    try {
      channelTask.check(isCurrent());
      await revalidate().timeout(const Duration(seconds: 5));
      channelTask.check(!disposed && isCurrent());
      final result = await action(channelTask);
      channelTask.check(!disposed && isCurrent());
      phase = completionPhase;
      return result;
    } on Object catch (error) {
      // Revoke before releasing the task and notifying synchronous listeners.
      // Binding cleanup still owns the old routes after this future fails.
      if (invalidateOnFailure) {
        requiresReopen = true;
        capabilities = _unconfigured();
      }
      if (phase == SecureCommunicationChannelPhase.indeterminate ||
          (channelTask.cancelled && channelTask.committed)) {
        phase = SecureCommunicationChannelPhase.indeterminate;
        requiresReopen = true;
        capabilities = _unconfigured();
        throw const SecureTransportIndeterminateException();
      }
      if (phase != SecureCommunicationChannelPhase.indeterminate) {
        phase = error is SecureTransportIndeterminateException
            ? SecureCommunicationChannelPhase.indeterminate
            : error is SecureTransportCancelledException ||
                  channelTask.cancelled
            ? SecureCommunicationChannelPhase.cancelled
            : SecureCommunicationChannelPhase.failed;
      }
      if (error is SecureTransportIndeterminateException) {
        requiresReopen = true;
        capabilities = _unconfigured();
      }
      rethrow;
    } finally {
      task = null;
      operationId = null;
      if (!disposed) notifyListeners();
    }
  }

  /// A hard lifecycle boundary revokes configured network work. It never
  /// turns an unconfirmed cancellation into a reusable adapter.
  Future<void> suspend() => suspending ??= _suspend();

  Future<void> _suspend() async {
    try {
      await cancel();
    } finally {
      try {
        await _disconnectMailbox();
      } finally {
        try {
          await _closeConfiguredTransports();
        } finally {
          ble = null;
          lan = null;
          lanEndpoint = null;
          lanPeerCode = null;
          capabilities = _unconfigured();
          suspending = null;
          if (!disposed) notifyListeners();
        }
      }
    }
  }

  @override
  void dispose() {
    disposed = true;
    unawaited(suspend().catchError((Object _) {}));
    mailboxReception.dispose();
    publicReception.dispose();
    super.dispose();
  }
}

extension SecureCommunicationAdmittedChannel
    on SecureCommunicationChannelSession {
  /// A suspended session already owns teardown. Rebinding an empty route
  /// during that teardown would incorrectly turn normal focus loss into a
  /// failed channel reconfiguration.
  Future<void> bindDirectTransport(SecureTransportAdapter? adapter) async {
    if (adapter == null) {
      final pending = suspending;
      if (pending != null) await pending;
      if (disposed || requiresReopen) {
        throw StateError('Channel session requires reopening.');
      }
      if (direct == null) return;
    }
    await bindAdmittedTransports(directAdapter: adapter, relayAdapter: relay);
  }

  Future<void> configureMailbox(SecureCommunicationMailboxSettings settings) =>
      _run((task) async {
        await mailboxReception.restore(task);
        if (pending) {
          throw StateError('Pending reception must be settled.');
        }
        await _disconnectMailbox();
        task.check(!disposed && isCurrent());
        final verifier = mailboxVerifier(settings);
        task.abort = () async {
          verifier.close();
          await _disconnectMailbox();
        };
        BlindMailboxHttpAdapter? opened;
        try {
          opened = await verifier.verifyAndCreateAdapter(
            capability: settings.capability,
          );
          task.check(isCurrent());
          mailbox = opened;
          opened = null;
          await _refresh(task);
        } finally {
          verifier.close();
          await opened?.close();
        }
      }, completionPhase: SecureCommunicationChannelPhase.idle);

  Future<void> configureOnlineReturn(SecureTransportAdapter adapter) =>
      _run((task) async {
        await mailboxReception.restore(task);
        if (pending) throw StateError('Pending reception must be settled.');
        await _disconnectMailbox();
        task.check(!disposed && isCurrent());
        onlineReturn = adapter;
        await _refresh(task);
      }, completionPhase: SecureCommunicationChannelPhase.idle);

  /// Takes ownership even if admission fails. The old routes are disconnected
  /// before new routes can be probed or used by another channel operation.
  Future<void> _bindAdmittedTransports({
    required SecureTransportAdapter? directAdapter,
    required SecureTransportAdapter? relayAdapter,
  }) async {
    final offered = <SecureTransportAdapter?>{directAdapter, relayAdapter};
    final eligible = !disposed && !busy && !requiresReopen;
    final reclaimed = <SecureTransportAdapter?>{};
    var installed = false;
    try {
      await _run(
        (channelTask) async {
          if ((directAdapter != null &&
                  directAdapter.kind != SecureTransportKind.direct) ||
              (relayAdapter != null &&
                  relayAdapter.kind != SecureTransportKind.relay)) {
            throw ArgumentError(
              'Admitted adapter has the wrong transport kind.',
            );
          }
          final previous = <SecureTransportAdapter?>{direct, relay};
          direct = null;
          relay = null;
          capabilities = SecureCommunicationChannelSession._unconfigured();
          notifyChannelListeners();
          try {
            await _closeTransports(previous.difference(offered));
            channelTask.check(!disposed && isCurrent());
            direct = directAdapter;
            relay = relayAdapter;
            installed = true;
            await _refresh(channelTask);
          } on Object {
            requiresReopen = true;
            capabilities = SecureCommunicationChannelSession._unconfigured();
            if (installed) await _closeConfiguredTransports();
            rethrow;
          }
        },
        invalidateOnFailure: true,
        completionPhase: SecureCommunicationChannelPhase.idle,
      );
    } on Object {
      if (eligible) {
        requiresReopen = true;
        capabilities = SecureCommunicationChannelSession._unconfigured();
        reclaimed.addAll([direct, relay]);
        await _closeConfiguredTransports();
      }
      rethrow;
    } finally {
      if (!installed) {
        await _closeTransports(
          offered.where(
            (adapter) =>
                !reclaimed.contains(adapter) &&
                !identical(adapter, direct) &&
                !identical(adapter, relay),
          ),
        );
      }
    }
  }
}

extension SecureCommunicationMailboxChannel
    on SecureCommunicationChannelSession {
  Future<void> configureAuthorizedRelay(
    SecureCommunicationRelaySettings settings, {
    required bool Function() isScopeCurrent,
  }) => _run(
    (task) async {
      await mailboxReception.restore(task);
      if (pending) throw StateError('Pending reception must be settled.');
      final previous = relay;
      relayRevocation = null;
      relay = null;
      await _closeOwnedTransport(previous);
      task.check(!disposed && isCurrent() && isScopeCurrent());
      final verifier = BlindMailboxDeploymentVerifier.pinnedAuthorizedRelay(
        trustAnchorsPem: [settings.mailbox.certificatePem],
        capability: settings.mailbox.capability,
        authorization: settings.authorization,
        isCurrent: () => !disposed && isCurrent() && isScopeCurrent(),
      );
      task.abort = () async => verifier.close();
      BlindMailboxHttpAdapter? opened;
      try {
        opened = await verifier.verifyAndCreateAdapter(
          capability: settings.mailbox.capability,
        );
        task.check(!disposed && isCurrent() && isScopeCurrent());
        relay = SecureCiphertextRelayAdapter.authorized(
          opened,
          settings.authorization,
          () => !disposed && isCurrent() && isScopeCurrent(),
        );
        opened = null;
        await _refresh(task);
      } finally {
        verifier.close();
        await opened?.close();
      }
    },
    invalidateOnFailure: true,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );

  Future<void> revokeRelayAuthorization() => _run(
    (task) async {
      final adapter = relay;
      if (adapter is! SecureCiphertextRelayAdapter || !adapter.authorized) {
        throw StateError('No scoped relay to revoke.');
      }
      final expiry = adapter.expiresAt!;
      var confirmed = false;
      try {
        await adapter.revokeAuthorization();
        confirmed = true;
      } finally {
        relayRevocation = (confirmed: confirmed, expiresAt: expiry);
        relay = null;
        await _refresh(task);
      }
    },
    invalidateOnFailure: true,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );

  Future<void> stagePublicCardInvitation({
    required DurablePublicContactCard card,
    required PublicContactCardIngressEntry entry,
    required int currentSlot,
    required PublicContactCardCatalogGateway catalog,
    required Future<PublicCardInvitationConnection> Function(
      PublicContactCardIngressEntry,
    )
    connect,
    required Future<void> Function(
      DurablePublicContactCard,
      PublicContactCardIngressEntry,
    )
    preparePairing,
    bool resumeReserved = false,
    int Function()? readCurrentSlot,
    Future<void> Function()? revalidatePairing,
  }) => _run((task) async {
    await mailboxReception.restore(task);
    if (pending) throw StateError('Resolve the pending inbox object first.');
    _checkPublicCardAdmission(resumeReserved: resumeReserved);
    final reception = PublicCardInvitationReception(
      catalog: catalog,
      connect: connect,
      preparePairing: preparePairing,
      retain: (bytes) => mailboxReception.retain(bytes, task),
      revalidate: () async {
        task.check(!disposed && isCurrent());
        await revalidate();
        await revalidatePairing?.call();
        task.check(!disposed && isCurrent());
      },
    );
    task.abort = reception.close;
    phase = SecureCommunicationChannelPhase.receiving;
    notifyChannelState();
    await reception.receive(
      card: card,
      entry: entry,
      currentSlot: currentSlot,
      resumeReserved: resumeReserved,
      readCurrentSlot: readCurrentSlot,
    );
  });

  // F-012 gate: limiter (when configured) passes before any reserve/read.
  void _checkPublicCardAdmission({bool resumeReserved = false}) {
    final operation = resumeReserved
        ? PublicContactCardRateLimitOperation.pull
        : PublicContactCardRateLimitOperation.reserve;
    final admission = publicCardRateLimiter?.check(operation);
    if (admission != null && admission.limited) {
      throw PublicContactCardRateLimitedException(
        operation: operation.name,
        retryAfter: admission.retryAfter,
      );
    }
  }

  /// Both HTTPS channels share one authenticated pending-inbox barrier.
  /// A pending object is resumed locally; changing routes never redownloads it.
  Future<void> receiveCiphertextRelay() => _run((task) async {
    await mailboxReception.restore(task);
    if (!pending) {
      final adapter = relay;
      if (adapter is! SecureCiphertextRelayAdapter) {
        throw StateError('Ciphertext relay is not configured.');
      }
      phase = SecureCommunicationChannelPhase.receiving;
      task.abort = adapter.authorized
          ? adapter.revokeAuthorization
          : adapter.close;
      notifyChannelState();
      final capsule = await adapter.receive(
        timeout: const Duration(seconds: 30),
      );
      task.check(!disposed && isCurrent());
      if (capsule == null) {
        throw const SecureMailboxException(SecureMailboxFailureCode.notFound);
      }
      final bytes = capsule.bytes;
      try {
        await mailboxReception.retain(bytes, task);
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
    }
    await mailboxReception.verify(task);
  });

  Future<void> receiveMailbox() => _run((task) async {
    await mailboxReception.restore(task);
    if (!pending) {
      final mailboxAdapter = mailbox;
      if (mailboxAdapter == null) {
        throw StateError('Mailbox is not configured.');
      }
      phase = SecureCommunicationChannelPhase.receiving;
      task.abort = _disconnectMailbox;
      notifyChannelState();
      final capsule = await mailboxAdapter.take(
        mailboxCapability: mailboxAdapter.capabilityConfig,
        maximumBytes: mailboxAdapter.capabilityConfig.bucketBytes,
        timeout: const Duration(seconds: 30),
      );
      task.check(!disposed && isCurrent());
      if (capsule == null) {
        throw const SecureMailboxException(SecureMailboxFailureCode.notFound);
      }
      final bytes = capsule.bytes;
      try {
        await mailboxReception.retain(bytes, task);
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
    }
    await mailboxReception.verify(task);
  });

  Future<void> restorePendingMailbox() => _run(
    mailboxReception.restore,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );

  Future<void> recoverPendingMailbox() => _run(
    mailboxReception.recover,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );

  Future<void> compactMailbox() => _run(
    mailboxReception.compact,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );

  Future<void> discardPending() => _run(
    mailboxReception.discard,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );
}

extension SecureCommunicationProviderFileChannel
    on SecureCommunicationChannelSession {
  /// A selected file proves byte equality only. It cannot settle a prior
  /// uncertain transport attempt or authorize another send.
  Future<bool> verifySavedFile({
    required SecureCommunicationSendRecord record,
    required Future<Uint8List?> Function() pick,
  }) => _run((task) async {
    final store = sendRecordStore;
    if (store == null || record.selection.kind != SecureTransportKind.airGap) {
      throw StateError('File record verification is unavailable.');
    }
    Future<void> checkOwner() async {
      final current = await store
          .read(record.logicalOperationId)
          .timeout(const Duration(seconds: 5));
      if (current == null ||
          current.attemptId != record.attemptId ||
          current.status != record.status ||
          current.transportOperationId != record.transportOperationId ||
          !listEquals(current.capsule, record.capsule)) {
        throw StateError('File record changed.');
      }
      task.check(!disposed && isCurrent());
    }

    await checkOwner();
    final bytes = await pick().timeout(const Duration(seconds: 105));
    if (bytes == null) throw const SecureTransportCancelledException();
    try {
      task.check(!disposed && isCurrent());
      await revalidate().timeout(const Duration(seconds: 5));
      await checkOwner();
      return bytes.length == record.capsuleLength &&
          listEquals(communicationFileDigest(bytes), record.capsuleDigest);
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }, completionPhase: SecureCommunicationChannelPhase.idle);

  Future<ToolboxPickerSaveResult> saveProviderFile({
    required SecureCommunicationArtifact artifact,
    required SecureCommunicationFileSaveOperation operation,
  }) => _run(
    (task) => _saveProviderFile(
      task,
      capsule: OpaqueDeliveryCapsule(artifact.encode()),
      logicalOperationId:
          SecureCommunicationRecordedSend.newLogicalOperationId(),
      nativeOrigin: artifact.nativeOrigin,
      operation: operation,
    ),
  );

  Future<ToolboxPickerSaveResult> resumeProviderFile({
    required String logicalOperationId,
    required SecureCommunicationFileSaveOperation operation,
  }) => _run((task) async {
    final record = await SecureCommunicationRecordedSend(sendRecordStore)
        .readRetryable(logicalOperationId);
    return _saveProviderFile(
      task,
      capsule: OpaqueDeliveryCapsule(record.capsule),
      logicalOperationId: record.logicalOperationId,
      attemptNumber: record.attemptNumber + 1,
      nativeOrigin: record.nativeOrigin,
      operation: operation,
    );
  });

  Future<ToolboxPickerSaveResult> _saveProviderFile(
    SecureCommunicationChannelTask task, {
    required OpaqueDeliveryCapsule capsule,
    required String logicalOperationId,
    required SecureCommunicationFileSaveOperation operation,
    SecureCommunicationSendOrigin? nativeOrigin,
    int attemptNumber = 1,
  }) async {
    final result = await SecureCommunicationRecordedFileSave(sendRecordStore)
        .run(
          capsule: capsule,
          logicalOperationId: logicalOperationId,
          nativeOrigin: nativeOrigin,
          attemptNumber: attemptNumber,
          operation: operation,
          task: task,
          isCurrent: () => !disposed && isCurrent(),
          revalidate: revalidate,
          onPrepared: (id) {
            operationId = id;
            phase = SecureCommunicationChannelPhase.sending;
            notifyChannelState();
          },
        );
    if (result.outcome == ToolboxPickerSaveOutcome.cancelledBeforeCommit) {
      throw const SecureTransportCancelledException();
    }
    return result;
  }
}

extension SecureCommunicationPublicCarrierChannel
    on SecureCommunicationChannelSession {
  Future<void> receivePublicCarrier({
    required Uri uri,
    required SecureCommunicationPublicDownload download,
    required Future<OpaqueDeliveryCapsule> Function(Uint8List) reveal,
    String? expectedSha256,
  }) => _run((task) async {
    await publicReception.restore(task);
    phase = SecureCommunicationChannelPhase.receiving;
    // Channel actions share this library's state and notification ownership.
    notifyChannelState();
    await publicReception.load(
      task: task,
      uri: uri,
      download: download,
      reveal: reveal,
      expectedSha256: expectedSha256,
    );
  });

  Future<void> continuePublicReception() => _run(publicReception.verify);

  Future<void> restorePublicReception() => _run(
    publicReception.restore,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );

  Future<void> recoverPublicReception() => _run(
    publicReception.inbox.recover,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );

  Future<void> discardPublicReception() => _run(
    publicReception.discard,
    completionPhase: SecureCommunicationChannelPhase.idle,
  );
}

extension SecureCommunicationConfiguredChannel
    on SecureCommunicationChannelSession {
  void bindLan(CommunicationLanEndpoint? endpoint, String peer) {
    if (disposed ||
        requiresReopen ||
        (identical(endpoint, lanEndpoint) && peer == lanPeerCode)) {
      return;
    }
    if (busy) return;
    lanEndpoint = endpoint;
    lanPeerCode = peer;
    lan = endpoint == null || peer.isEmpty
        ? null
        : SecureLanTransportAdapter(endpoint: endpoint, peerCode: peer);
    replaceCapability(
      const SecureTransportCapability(
        kind: SecureTransportKind.lan,
        state: SecureCapabilityState.unavailable,
        reasonCode: 'lan_endpoint_not_selected',
        maxBytes: 0,
      ),
    );
    notifyChannelListeners();
    final adapter = lan;
    if (adapter != null) {
      unawaited(
        adapter.capability().then((value) {
          if (disposed ||
              requiresReopen ||
              !isCurrent() ||
              !identical(adapter, lan)) {
            return;
          }
          replaceCapability(value);
          notifyChannelListeners();
        }),
      );
    }
  }

  /// New sends and retries use the same admission path. A retry always
  /// supplies the persisted capsule, without re-encoding the artifact.
  Future<TransportDispatchReceipt> dispatchSend({
    required SecureCommunicationChannelTask task,
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required SecureFileDeliveryTarget? fileTarget,
    required SecurePublicCarrierTransportAdapter? publicCarrier,
    required String logicalOperationId,
    int attemptNumber = 1,
    SecureCommunicationSendOrigin? nativeOrigin,
  }) async {
    task.check(!disposed && isCurrent());
    final registry = registryForAdapter(
      publicCarrier: publicCarrier,
      file: fileTarget == null
          ? null
          : SecureFileTransportAdapter(target: fileTarget),
    );
    SecureTransportSelection? route = selection;
    if (sendRecordStore != null &&
        (selection.kind == SecureTransportKind.automatic ||
            selection.kind == SecureTransportKind.mailbox ||
            selection.kind == SecureTransportKind.relay)) {
      route = await registry.preflightSend(
        capsule: capsule,
        selection: selection,
        isCurrent: () => !task.cancelled && !disposed && isCurrent(),
      );
      task.check(!disposed && isCurrent());
    }
    final admitted = route;
    return SecureCommunicationRecordedSend(sendRecordStore).run(
      capsule: capsule,
      selection: admitted ?? selection,
      logicalOperationId: logicalOperationId,
      attemptNumber: attemptNumber,
      nativeOrigin: nativeOrigin,
      task: task,
      isCurrent: () => !disposed && isCurrent(),
      publicCarrierFor: publicCarrier == null
          ? null
          : (receipt) {
              final publication = publicCarrier.publicationFor(
                receipt.operationId,
              );
              if (publication == null) {
                throw const SecureTransportIndeterminateException();
              }
              return SecurePublicCarrierReference(
                uri: publication.uri,
                fingerprint: publication.carrierFingerprint,
              );
            },
      recoveryCarrierFor: publicCarrier == null
          ? null
          : (operationId) {
              final publication = publicCarrier.unverifiedPublicationFor(
                operationId,
              );
              if (publication == null) {
                throw const SecureTransportIndeterminateException();
              }
              return SecurePublicCarrierReference(
                uri: publication.uri,
                fingerprint: publication.carrierFingerprint,
                verified: false,
              );
            },
      dispatch: (prepare, started) {
        if (admitted == null) {
          throw CommunicationOperationIssue.transportUnavailable;
        }
        return sendExactThroughRegistry(
          channelTask: task,
          capsule: capsule,
          selection: admitted,
          registry: registry,
          prepare: prepare,
          started: started,
        );
      },
    );
  }
}
