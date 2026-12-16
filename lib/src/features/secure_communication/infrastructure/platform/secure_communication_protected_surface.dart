// Public named parameters intentionally map to private implementation fields.
// ignore_for_file: prefer_initializing_formals

import '../../../../services/toolbox_secure_secret.dart';
import '../../application/protected_message_ports.dart';
import '../../application/communication_operation_result.dart';
import '../../domain/conversation_models.dart';
import '../native/secure_communication_native_protected_message.dart';

/// Presents a Rust-owned message through the communication-specific native
/// surface. No message bytes are projected into Dart.
final class SecureCommunicationProtectedSurface
    implements ProtectedMessageSurfacePort {
  SecureCommunicationProtectedSurface({
    required bool Function() runtimeCapabilityAvailable,
    required String title,
    required String dismissLabel,
    ToolboxSecureSecretService? secureSecretService,
  }) : _runtimeCapabilityAvailable = runtimeCapabilityAvailable,
       _title = _validateLabel(title, 'title'),
       _dismissLabel = _validateLabel(dismissLabel, 'dismissLabel'),
       _secureSecretService =
           secureSecretService ?? ToolboxSecureSecretService();

  final bool Function() _runtimeCapabilityAvailable;
  final String _title;
  final String _dismissLabel;
  final ToolboxSecureSecretService _secureSecretService;

  @override
  bool supports(SecureCommunicationProfile profile) =>
      profile.requiresProtectedSurface && _runtimeCapabilityAvailable();

  @override
  Future<void> show({
    required ProtectedMessageHandle message,
    required Duration maximumDuration,
  }) async {
    if (!_runtimeCapabilityAvailable() ||
        message is! SecureCommunicationNativeProtectedMessage) {
      throw StateError('Protected message surface is unavailable.');
    }
    final result = await _secureSecretService.revealCommunicationMessage(
      message.credentialForNativeUse,
      ToolboxSecureSecretReveal(
        title: _title,
        dismissLabel: _dismissLabel,
        maximumDuration: maximumDuration,
      ),
    );
    if (result.status == ToolboxSecureSecretActionStatus.cancelled) {
      throw CommunicationOperationIssue.cancelled;
    }
    if (result.status != ToolboxSecureSecretActionStatus.completed) {
      throw StateError('Protected message reveal was rejected.');
    }
  }

  @override
  Future<void> close(ProtectedSurfaceCloseReason reason) async {
    final result = await _secureSecretService.cancelActiveSensitiveAction();
    if (result.status != ToolboxSecureSecretActionStatus.completed &&
        result.status != ToolboxSecureSecretActionStatus.cancelled) {
      throw StateError('Protected message surface could not be closed.');
    }
  }

  static String _validateLabel(String value, String name) {
    if (value.isEmpty || value.length > 512) {
      throw ArgumentError.value(value.length, name);
    }
    return value;
  }
}
