import '../domain/authenticator_extended_v1_account.dart';
import '../domain/authenticator_extended_v1_import.dart';
import 'authenticator_extended_v1_import_staging.dart';
import 'authenticator_extended_v1_ports.dart';

typedef AuthenticatorExtendedV1DuplicateProbe = Future<bool> Function(
  AuthenticatorExtendedV1ImportMetadata metadata,
);

/// Coordinates review, duplicate warning and the single repository commit.
/// A persistence failure closes the workspace because its in-memory state has
/// already diverged from the durable file.
final class AuthenticatorExtendedV1ImportUseCase {
  const AuthenticatorExtendedV1ImportUseCase({
    required this.workspace,
    required this.persist,
    this.duplicateProbe,
  });

  final AuthenticatorExtendedV1WorkspacePort workspace;
  final Future<void> Function() persist;
  final AuthenticatorExtendedV1DuplicateProbe? duplicateProbe;

  Future<AuthenticatorExtendedV1ImportCommitResult> commit({
    required AuthenticatorExtendedV1ImportStaging staging,
    required DateTime nowUtc,
    required String workspaceId,
    required int operationEpoch,
    required String scannerRouteId,
    String group = '',
    String iconKey = '',
    bool favorite = false,
    bool allowDuplicate = false,
  }) async {
    if (!staging.matchesContext(
      workspaceId: workspaceId,
      operationEpoch: operationEpoch,
      scannerRouteId: scannerRouteId,
    )) {
      staging.invalidate();
      throw StateError(
        'Extended Authenticator v1 import context is no longer valid.',
      );
    }
    final review = staging.review;
    if (review == null || !review.accepted) {
      throw StateError('Extended Authenticator v1 import review is required.');
    }
    final metadata = staging.metadata;
    final duplicate = await duplicateProbe?.call(metadata) ?? false;
    if (duplicate && !review.duplicateFound) {
      staging.setReview(
        AuthenticatorExtendedV1ImportReview(
          accepted: review.accepted,
          duplicateFound: true,
          warning:
              'An account with the same issuer and account already exists.',
        ),
      );
    }
    if (duplicate && !allowDuplicate) {
      throw AuthenticatorExtendedV1DuplicateException(metadata.accountName);
    }
    final artifact = staging.consume(nowUtc);
    try {
      final account = await workspace.importAccount(
        artifact: artifact,
        group: group,
        iconKey: iconKey,
        favorite: favorite,
      );
      try {
        await persist();
      } catch (_) {
        await workspace.close();
        rethrow;
      }
      return AuthenticatorExtendedV1ImportCommitResult(
        account: account,
        duplicateWarningShown: duplicate,
      );
    } finally {
      artifact.dispose();
    }
  }
}

final class AuthenticatorExtendedV1DuplicateException implements Exception {
  const AuthenticatorExtendedV1DuplicateException(this.accountName);

  final String accountName;

  @override
  String toString() =>
      'Extended Authenticator v1 account already exists: $accountName.';
}

final class AuthenticatorExtendedV1ImportCommitResult {
  const AuthenticatorExtendedV1ImportCommitResult({
    required this.account,
    required this.duplicateWarningShown,
  });

  final AuthenticatorExtendedV1Account account;
  final bool duplicateWarningShown;
}
