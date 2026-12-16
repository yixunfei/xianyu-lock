import 'package:flutter/material.dart';

import '../../../features/password_derivation/domain/derivation_biometry.dart';
import '../../shared/crypto_tool_widgets.dart';
import 'password_derivation_dialogs.dart';

String biometryText(BuildContext context, String key) =>
    cryptoToolText(context, 'toolbox.crypto.mapping.$key');

String biometryIssueText(BuildContext context, BiometryIssue issue) =>
    switch (issue) {
      BiometryIssue.unavailable => derivationText(
        context,
        'biometric_unavailable',
      ),
      BiometryIssue.needsRecovery => derivationText(context, 'profile_loaded'),
      BiometryIssue.notEnrolled => biometryText(context, 'not_enrolled'),
      BiometryIssue.lockedOut => biometryText(context, 'locked_out'),
      BiometryIssue.cancelled => biometryText(context, 'cancelled'),
    };

IconData biometryIcon(DerivationBiometricCapability? capability) =>
    switch (capability?.method) {
      DerivationBiometry.faceID => Icons.face_rounded,
      DerivationBiometry.androidStrong => Icons.verified_user_outlined,
      _ => Icons.fingerprint_rounded,
    };

/// Shows device capabilities without initiating a system prompt.
class DerivationBiometricNotice extends StatelessWidget {
  const DerivationBiometricNotice({
    super.key,
    required this.capability,
    required this.onRetry,
  });

  final DerivationBiometricCapability? capability;
  final VoidCallback? onRetry;

  @override
  Widget build(BuildContext context) {
    final current = capability;
    if (current == null) return const LinearProgressIndicator();
    final issue = current.issue;
    final label = switch (current.method) {
      DerivationBiometry.faceID => 'Face ID',
      DerivationBiometry.touchID => 'Touch ID',
      _ => null,
    };
    if (issue != null) {
      return Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          if (label != null) Text(label),
          Text(
            current.method == DerivationBiometry.faceID &&
                    issue == BiometryIssue.unavailable
                ? biometryText(context, 'face_unavailable')
                : biometryIssueText(context, issue),
            style: TextStyle(color: Theme.of(context).colorScheme.error),
          ),
          TextButton.icon(
            key: const ValueKey('biometry_retry'),
            onPressed: onRetry,
            icon: const Icon(Icons.refresh),
            label: Text(biometryText(context, 'retry')),
          ),
        ],
      );
    }
    if (current.method == DerivationBiometry.system) {
      return const SizedBox.shrink();
    }
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        if (current.promptMessage case final hint?)
          Text(hint, style: Theme.of(context).textTheme.titleSmall),
        Text(
          biometryText(context, switch (current.method) {
            DerivationBiometry.faceID => 'face_id',
            DerivationBiometry.touchID => 'touch_id',
            _ => 'android_strong',
          }),
        ),
      ],
    );
  }
}
