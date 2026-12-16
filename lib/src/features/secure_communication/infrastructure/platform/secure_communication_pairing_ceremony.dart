import 'dart:async';
import 'dart:ffi';

import 'package:flutter/services.dart';

import '../../application/durable_pairing_ports.dart';
import '../../application/native_pairing_ceremony.dart';
import '../../application/communication_operation_result.dart';
import '../../../../services/toolbox_native_prompt_interaction.dart';

@Native<Int32 Function(Uint64)>(
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
  symbol: 'cvt_secure_communication_pairing_confirmation_destroy',
)
external int _destroyConfirmation(int handle);

final class SecureCommunicationPlatformPairingCeremony
    implements SecureCommunicationNativePairingCeremony {
  const SecureCommunicationPlatformPairingCeremony(
    this.pairing, {
    required this.revalidate,
    required this.coordinator,
  });
  final SecureCommunicationDurablePairingUseCases pairing;
  final Future<void> Function() revalidate;
  final ToolboxNativePromptInteractionCoordinator coordinator;
  static const _channel = MethodChannel(
    'app.vocabulary.cipher_vault_toolbox/secure_communication_pairing',
  );

  @override
  Future<SecureCommunicationPairingConfirmation> confirm({
    required SecureCommunicationDurableInvitationHandle localInvitation,
    required SecureCommunicationDurableInvitationHandle peerInvitation,
    required int Function() currentSlot,
  }) async {
    if (localInvitation is! NativeSecureCommunicationDurablePairingHandle ||
        peerInvitation is! NativeSecureCommunicationDurablePairingHandle) {
      throw StateError('Native invitation handles are required.');
    }
    var abandoned = false;
    var ownedHandle = 0;
    ToolboxNativePromptInteraction? interaction;
    try {
      await revalidate();
      interaction = coordinator.tryBegin(
        purpose: 'communication-trusted-pairing',
      );
      if (interaction == null) throw CommunicationOperationIssue.cancelled;
      final active = interaction;
      unawaited(
        active.whenTerminated.then((_) {
          if (active.phase == ToolboxNativePromptInteractionPhase.cancelled) {
            unawaited(
              _channel.invokeMethod<void>('cancel').catchError((Object _) {}),
            );
          }
        }),
      );
      final pending = _channel
          .invokeMapMethod<String, Object?>('confirm', {
            'protocolVersion': 1,
            'localInvitation':
                (localInvitation
                        as NativeSecureCommunicationDurablePairingHandle)
                    .nativeReference
                    .handleForNativePlatformUse,
            'peerInvitation':
                (peerInvitation
                        as NativeSecureCommunicationDurablePairingHandle)
                    .nativeReference
                    .handleForNativePlatformUse,
          })
          .then((response) {
            final handle = response?['confirmationHandle'];
            if (abandoned && handle is int && handle > 0) {
              _destroyConfirmation(handle);
            }
            return response;
          });
      final response = await Future.any([
        pending,
        active.whenTerminated.then<Map<String, Object?>?>((_) {
          throw CommunicationOperationIssue.cancelled;
        }),
      ]).timeout(const Duration(seconds: 125));
      final handle = response?['confirmationHandle'];
      if (handle is int && handle > 0) ownedHandle = handle;
      await Future<void>.delayed(Duration.zero);
      if (!coordinator.markPromptReturned(interaction) ||
          !await coordinator.waitUntilAdoptable(interaction) ||
          !coordinator.complete(interaction)) {
        throw CommunicationOperationIssue.cancelled;
      }
      if (response?['status'] == 'cancelled' && ownedHandle == 0) {
        throw CommunicationOperationIssue.cancelled;
      }
      if (response?.length != 3 ||
          response?['protocolVersion'] != 1 ||
          response?['status'] != 'completed' ||
          ownedHandle == 0) {
        throw StateError('Native pairing was not confirmed.');
      }
      await revalidate();
      final confirmation = _adoptConfirmation(
        peerInvitation,
        currentSlot(),
        ownedHandle,
      );
      ownedHandle = 0;
      return confirmation;
    } finally {
      abandoned = true;
      if (interaction != null) {
        coordinator.cancel(interaction);
        unawaited(
          _channel.invokeMethod<void>('cancel').catchError((Object _) {}),
        );
      }
      if (ownedHandle != 0) _destroyConfirmation(ownedHandle);
    }
  }

  SecureCommunicationPairingConfirmation _adoptConfirmation(
    SecureCommunicationDurableInvitationHandle peer,
    int slot,
    int handle,
  ) {
    final facts = pairing.inspectPairing(pairing: peer, currentSlot: slot);
    return SecureCommunicationPairingConfirmation(
      identityGeneration: facts.identityGeneration,
      confirmedPeerRoot: facts.rootPublicKey,
      confirmedInvitationDigest: facts.invitationDigest,
      nativeConfirmationHandle: handle,
      releaseNative: _destroyConfirmation,
    );
  }
}
