import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

import 'crypto_native/crypto_native.dart';
import 'password_vault_biometric/password_vault_biometric_models.dart';
import 'password_vault_biometric/password_vault_biometric_protocol.dart';
import 'toolbox_native_prompt_interaction.dart';

export 'password_vault_biometric/password_vault_biometric_models.dart';

abstract interface class PasswordVaultBiometricBindingService {
  Future<PasswordVaultBiometricCapability> capability();

  Future<PasswordVaultBiometricBindingState> inspect({
    required String localVaultId,
  });

  Future<PasswordVaultBiometricEnrollmentResult> enroll({
    required String localVaultId,
    required String authenticatedVaultId,
    required String viewId,
    required int credentialGeneration,
    required CryptoNativeCredentialHandle credential,
    required String localizedReason,
  });

  Future<PasswordVaultBiometricUnlockResult> unlock({
    required String localVaultId,
    required String localizedReason,
  });

  Future<PasswordVaultBiometricRemovalResult> remove({
    required String localVaultId,
    String? expectedAuthenticatedVaultId,
    String? expectedViewId,
    int? expectedCredentialGeneration,
  });
}

final class PlatformPasswordVaultBiometricBindingService
    implements PasswordVaultBiometricBindingService {
  PlatformPasswordVaultBiometricBindingService({
    MethodChannel? channel,
    this.promptInteractionCoordinator,
    this.promptAdoptionTimeout = const Duration(seconds: 5),
  }) : _protocol = PasswordVaultBiometricProtocol(
         channel ?? const MethodChannel(passwordVaultBiometricChannelName),
       ) {
    if (promptAdoptionTimeout <= Duration.zero) {
      throw ArgumentError.value(promptAdoptionTimeout, 'promptAdoptionTimeout');
    }
  }

  final PasswordVaultBiometricProtocol _protocol;
  final ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator;
  final Duration promptAdoptionTimeout;

  @override
  Future<PasswordVaultBiometricCapability> capability() async {
    final requestId = _protocol.newRequestId();
    try {
      final response = await _protocol.invoke('getCapabilities', {
        'protocolVersion': passwordVaultBiometricProtocolVersion,
        'requestId': requestId,
      });
      _protocol.requireEnvelope(
        response,
        requestId: requestId,
        keys: const {
          'protocolVersion',
          'requestId',
          'available',
          'strongDeviceBinding',
          'securityLevel',
        },
      );
      final available = response['available'];
      final reportedStrong = response['strongDeviceBinding'];
      final securityLevel = PasswordVaultBiometricSecurityLevel.fromWireValue(
        response['securityLevel'],
      );
      if (available is! bool ||
          reportedStrong is! bool ||
          securityLevel == null ||
          reportedStrong !=
              (available && securityLevel.isStrongDeviceBinding)) {
        throw const PasswordVaultBiometricProtocolException(
          'Capability response is invalid.',
        );
      }
      return PasswordVaultBiometricCapability(
        available: available && (!Platform.isAndroid || reportedStrong),
        securityLevel: securityLevel,
      );
    } on PasswordVaultBiometricProtocolException {
      return const PasswordVaultBiometricCapability(
        available: false,
        securityLevel: PasswordVaultBiometricSecurityLevel.unknown,
      );
    }
  }

  @override
  Future<PasswordVaultBiometricBindingState> inspect({
    required String localVaultId,
  }) async {
    _validateIdentifier(localVaultId, 'localVaultId');
    final requestId = _protocol.newRequestId();
    try {
      final response = await _protocol.invoke('inspect', {
        'protocolVersion': passwordVaultBiometricProtocolVersion,
        'requestId': requestId,
        'localVaultId': localVaultId,
      });
      _protocol.requireEnvelope(
        response,
        requestId: requestId,
        keys: const {'protocolVersion', 'requestId', 'status'},
      );
      return PasswordVaultBiometricBindingState(switch (response['status']) {
        'absent' => PasswordVaultBiometricBindingStatus.absent,
        'enrolled' => PasswordVaultBiometricBindingStatus.enrolled,
        'stale' => PasswordVaultBiometricBindingStatus.stale,
        'unavailable' => PasswordVaultBiometricBindingStatus.unavailable,
        _ => throw const PasswordVaultBiometricProtocolException(
          'Unknown binding status.',
        ),
      });
    } on PasswordVaultBiometricProtocolException {
      return const PasswordVaultBiometricBindingState(
        PasswordVaultBiometricBindingStatus.unavailable,
      );
    }
  }

  @override
  Future<PasswordVaultBiometricEnrollmentResult> enroll({
    required String localVaultId,
    required String authenticatedVaultId,
    required String viewId,
    required int credentialGeneration,
    required CryptoNativeCredentialHandle credential,
    required String localizedReason,
  }) async {
    _validateIdentity(
      localVaultId: localVaultId,
      authenticatedVaultId: authenticatedVaultId,
      viewId: viewId,
      credentialGeneration: credentialGeneration,
      localizedReason: localizedReason,
    );
    final requestId = _protocol.newRequestId();
    final staged = Platform.isAndroid;
    final outcome = await _runPrompt(
      purpose: 'password-vault-biometric-enroll',
      rejected: () => const PasswordVaultBiometricEnrollmentResult(
        PasswordVaultBiometricEnrollmentStatus.cancelled,
      ),
      rejectValue: (value) => staged
          ? const PasswordVaultBiometricEnrollmentResult(
              PasswordVaultBiometricEnrollmentStatus.cancelled,
            )
          : _rejectEnrollmentResult(
              value,
              localVaultId: localVaultId,
              authenticatedVaultId: authenticatedVaultId,
              viewId: viewId,
              credentialGeneration: credentialGeneration,
            ),
      invoke: () => _enrollPlatform(
        requestId: requestId,
        localVaultId: localVaultId,
        authenticatedVaultId: authenticatedVaultId,
        viewId: viewId,
        credentialGeneration: credentialGeneration,
        credential: credential,
        localizedReason: localizedReason,
      ),
    );
    if (!staged) return outcome;
    final commit =
        outcome.status == PasswordVaultBiometricEnrollmentStatus.enrolled;
    try {
      final response = await _protocol.invoke(
        commit ? 'commitEnrollment' : 'abortEnrollment',
        {
          'protocolVersion': passwordVaultBiometricProtocolVersion,
          'requestId': requestId,
        },
      );
      _protocol.requireEnvelope(
        response,
        requestId: requestId,
        keys: const {'protocolVersion', 'requestId', 'status'},
      );
      if (!commit || response['status'] == 'enrolled') return outcome;
      return const PasswordVaultBiometricEnrollmentResult(
        PasswordVaultBiometricEnrollmentStatus.failed,
      );
    } on PasswordVaultBiometricProtocolException {
      return commit
          ? const PasswordVaultBiometricEnrollmentResult(
              PasswordVaultBiometricEnrollmentStatus.indeterminate,
            )
          : outcome;
    }
  }

  @override
  Future<PasswordVaultBiometricUnlockResult> unlock({
    required String localVaultId,
    required String localizedReason,
  }) {
    _validateIdentifier(localVaultId, 'localVaultId');
    _validateReason(localizedReason);
    return _runPrompt(
      purpose: 'password-vault-biometric-unlock',
      rejected: () => PasswordVaultBiometricUnlockResult.outcome(
        PasswordVaultBiometricUnlockStatus.cancelled,
      ),
      rejectValue: (result) {
        result.dispose();
        return PasswordVaultBiometricUnlockResult.outcome(
          PasswordVaultBiometricUnlockStatus.cancelled,
        );
      },
      invoke: () => _unlockPlatform(
        localVaultId: localVaultId,
        localizedReason: localizedReason,
      ),
    );
  }

  @override
  Future<PasswordVaultBiometricRemovalResult> remove({
    required String localVaultId,
    String? expectedAuthenticatedVaultId,
    String? expectedViewId,
    int? expectedCredentialGeneration,
  }) async {
    _validateIdentifier(localVaultId, 'localVaultId');
    if (expectedAuthenticatedVaultId != null) {
      _validateIdentifier(
        expectedAuthenticatedVaultId,
        'expectedAuthenticatedVaultId',
      );
    }
    if (expectedViewId != null) {
      _validateIdentifier(expectedViewId, 'expectedViewId');
    }
    if (expectedCredentialGeneration != null &&
        expectedCredentialGeneration <= 0) {
      throw ArgumentError.value(
        expectedCredentialGeneration,
        'expectedCredentialGeneration',
      );
    }
    final requestId = _protocol.newRequestId();
    try {
      final response = await _protocol.invoke('remove', {
        'protocolVersion': passwordVaultBiometricProtocolVersion,
        'requestId': requestId,
        'localVaultId': localVaultId,
        'expectedAuthenticatedVaultId': expectedAuthenticatedVaultId,
        'expectedViewId': expectedViewId,
        'expectedCredentialGeneration': expectedCredentialGeneration,
      });
      _protocol.requireEnvelope(
        response,
        requestId: requestId,
        keys: const {'protocolVersion', 'requestId', 'status'},
      );
      return PasswordVaultBiometricRemovalResult(switch (response['status']) {
        'removed' => PasswordVaultBiometricRemovalStatus.removed,
        'absent' => PasswordVaultBiometricRemovalStatus.absent,
        'identityMismatch' =>
          PasswordVaultBiometricRemovalStatus.identityMismatch,
        'unavailable' => PasswordVaultBiometricRemovalStatus.unavailable,
        _ => PasswordVaultBiometricRemovalStatus.failed,
      });
    } on PasswordVaultBiometricProtocolException {
      return const PasswordVaultBiometricRemovalResult(
        PasswordVaultBiometricRemovalStatus.unavailable,
      );
    }
  }

  Future<PasswordVaultBiometricEnrollmentResult> _enrollPlatform({
    required String requestId,
    required String localVaultId,
    required String authenticatedVaultId,
    required String viewId,
    required int credentialGeneration,
    required CryptoNativeCredentialHandle credential,
    required String localizedReason,
  }) async {
    final lease = credential.duplicate();
    try {
      final response = await _protocol.invoke('enroll', {
        'protocolVersion': passwordVaultBiometricProtocolVersion,
        'requestId': requestId,
        'localVaultId': localVaultId,
        'authenticatedVaultId': authenticatedVaultId,
        'viewId': viewId,
        'credentialGeneration': credentialGeneration,
        'credentialHandle': lease.handleForNativePlatformUse,
        'localizedReason': localizedReason,
      });
      _protocol.requireEnvelope(
        response,
        requestId: requestId,
        keys: const {'protocolVersion', 'requestId', 'status'},
      );
      final status = switch (response['status']) {
        'prepared' when Platform.isAndroid =>
          PasswordVaultBiometricEnrollmentStatus.enrolled,
        'enrolled' when !Platform.isAndroid =>
          PasswordVaultBiometricEnrollmentStatus.enrolled,
        'cancelled' => PasswordVaultBiometricEnrollmentStatus.cancelled,
        'unavailable' => PasswordVaultBiometricEnrollmentStatus.unavailable,
        'failed' => PasswordVaultBiometricEnrollmentStatus.failed,
        _ => throw const PasswordVaultBiometricProtocolException(
          'Unknown enrollment status.',
        ),
      };
      return PasswordVaultBiometricEnrollmentResult(status);
    } on PasswordVaultBiometricProtocolException {
      if (Platform.isAndroid) {
        return const PasswordVaultBiometricEnrollmentResult(
          PasswordVaultBiometricEnrollmentStatus.failed,
        );
      }
      // An unreadable iOS reply cannot distinguish the previous Keychain
      // item from a replacement with the same vault identity.
      if (Platform.isIOS) {
        return const PasswordVaultBiometricEnrollmentResult(
          PasswordVaultBiometricEnrollmentStatus.indeterminate,
        );
      }
      return _compensateUncertainEnrollment(
        localVaultId: localVaultId,
        authenticatedVaultId: authenticatedVaultId,
        viewId: viewId,
        credentialGeneration: credentialGeneration,
        cleanupSuccessStatus: PasswordVaultBiometricEnrollmentStatus.failed,
      );
    } finally {
      lease.dispose();
    }
  }

  Future<PasswordVaultBiometricUnlockResult> _unlockPlatform({
    required String localVaultId,
    required String localizedReason,
  }) async {
    final requestId = _protocol.newRequestId();
    try {
      final response = await _protocol.invoke('unlock', {
        'protocolVersion': passwordVaultBiometricProtocolVersion,
        'requestId': requestId,
        'localVaultId': localVaultId,
        'localizedReason': localizedReason,
      });
      const keys = {
        'protocolVersion',
        'requestId',
        'status',
        'handle',
        'utf16Length',
        'protection',
        'authenticatedVaultId',
        'viewId',
        'credentialGeneration',
      };
      _protocol.requireEnvelope(response, requestId: requestId, keys: keys);
      if (response['status'] != 'accepted') {
        _protocol.discardUnexpectedHandle(response['handle']);
        return PasswordVaultBiometricUnlockResult.outcome(
          switch (response['status']) {
            'cancelled' => PasswordVaultBiometricUnlockStatus.cancelled,
            'notEnrolled' => PasswordVaultBiometricUnlockStatus.notEnrolled,
            'stale' => PasswordVaultBiometricUnlockStatus.stale,
            'unavailable' => PasswordVaultBiometricUnlockStatus.unavailable,
            _ => PasswordVaultBiometricUnlockStatus.failed,
          },
        );
      }
      final vaultId = response['authenticatedVaultId'];
      final viewId = response['viewId'];
      final generation = PasswordVaultBiometricProtocol.exactInt(
        response['credentialGeneration'],
      );
      if (vaultId is! String ||
          viewId is! String ||
          generation == null ||
          generation <= 0 ||
          !PasswordVaultBiometricProtocol.isBoundedIdentifier(vaultId) ||
          !PasswordVaultBiometricProtocol.isBoundedIdentifier(viewId)) {
        _protocol.discardUnexpectedHandle(response['handle']);
        throw const PasswordVaultBiometricProtocolException(
          'Accepted binding identity is invalid.',
        );
      }
      return PasswordVaultBiometricUnlockResult.accepted(
        credential: _protocol.adoptCredential(response),
        authenticatedVaultId: vaultId,
        viewId: viewId,
        credentialGeneration: generation,
      );
    } on PasswordVaultBiometricProtocolException {
      return PasswordVaultBiometricUnlockResult.outcome(
        PasswordVaultBiometricUnlockStatus.unavailable,
      );
    }
  }

  Future<PasswordVaultBiometricEnrollmentResult> _rejectEnrollmentResult(
    PasswordVaultBiometricEnrollmentResult result, {
    required String localVaultId,
    required String authenticatedVaultId,
    required String viewId,
    required int credentialGeneration,
  }) {
    if (result.status != PasswordVaultBiometricEnrollmentStatus.enrolled) {
      return Future<PasswordVaultBiometricEnrollmentResult>.value(
        result.status == PasswordVaultBiometricEnrollmentStatus.indeterminate
            ? result
            : const PasswordVaultBiometricEnrollmentResult(
                PasswordVaultBiometricEnrollmentStatus.cancelled,
              ),
      );
    }
    return _compensateUncertainEnrollment(
      localVaultId: localVaultId,
      authenticatedVaultId: authenticatedVaultId,
      viewId: viewId,
      credentialGeneration: credentialGeneration,
      cleanupSuccessStatus: PasswordVaultBiometricEnrollmentStatus.cancelled,
    );
  }

  Future<PasswordVaultBiometricEnrollmentResult>
  _compensateUncertainEnrollment({
    required String localVaultId,
    required String authenticatedVaultId,
    required String viewId,
    required int credentialGeneration,
    required PasswordVaultBiometricEnrollmentStatus cleanupSuccessStatus,
  }) async {
    try {
      final removal = await remove(
        localVaultId: localVaultId,
        expectedAuthenticatedVaultId: authenticatedVaultId,
        expectedViewId: viewId,
        expectedCredentialGeneration: credentialGeneration,
      );
      if (removal.status == PasswordVaultBiometricRemovalStatus.removed ||
          removal.status == PasswordVaultBiometricRemovalStatus.absent) {
        return PasswordVaultBiometricEnrollmentResult(cleanupSuccessStatus);
      }
    } on Object {
      // The exact-identity cleanup could not be proven. Do not downgrade this
      // state to an ordinary cancellation or expose a platform error payload.
    }
    return const PasswordVaultBiometricEnrollmentResult(
      PasswordVaultBiometricEnrollmentStatus.indeterminate,
    );
  }

  Future<T> _runPrompt<T>({
    required String purpose,
    required T Function() rejected,
    required FutureOr<T> Function(T value) rejectValue,
    required Future<T> Function() invoke,
  }) async {
    final coordinator = promptInteractionCoordinator;
    if (coordinator == null) {
      return invoke();
    }
    final interaction = coordinator.tryBegin(purpose: purpose);
    if (interaction == null) {
      return rejected();
    }
    late T value;
    var ownsValue = false;
    try {
      value = await invoke();
      ownsValue = true;
      // Process focus/lifecycle notifications queued behind the platform
      // result before deciding whether its native handle may be adopted.
      await Future<void>.delayed(Duration.zero);
      if (!coordinator.markPromptReturned(interaction) ||
          !await coordinator.waitUntilAdoptable(
            interaction,
            timeout: promptAdoptionTimeout,
          ) ||
          !coordinator.complete(interaction)) {
        final replacement = await rejectValue(value);
        ownsValue = false;
        return replacement;
      }
      ownsValue = false;
      return value;
    } catch (_) {
      if (ownsValue) {
        try {
          await rejectValue(value);
        } on Object {
          // Preserve the original prompt/coordinator failure.
        }
      }
      coordinator.cancel(
        interaction,
        reason: ToolboxNativePromptCancellationReason.promptFailed,
      );
      rethrow;
    }
  }
}

void _validateIdentity({
  required String localVaultId,
  required String authenticatedVaultId,
  required String viewId,
  required int credentialGeneration,
  required String localizedReason,
}) {
  _validateIdentifier(localVaultId, 'localVaultId');
  _validateIdentifier(authenticatedVaultId, 'authenticatedVaultId');
  _validateIdentifier(viewId, 'viewId');
  if (credentialGeneration <= 0) {
    throw ArgumentError.value(credentialGeneration, 'credentialGeneration');
  }
  _validateReason(localizedReason);
}

void _validateIdentifier(String value, String name) {
  if (!PasswordVaultBiometricProtocol.isBoundedIdentifier(value)) {
    throw ArgumentError.value(value, name);
  }
}

void _validateReason(String value) {
  if (value.isEmpty || value.length > 256 || value.codeUnits.contains(0)) {
    throw ArgumentError.value(value, 'localizedReason');
  }
}
