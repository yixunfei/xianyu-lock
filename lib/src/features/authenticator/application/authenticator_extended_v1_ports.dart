import '../domain/authenticator_extended_v1_account.dart';
import '../domain/authenticator_extended_v1_code.dart';
import '../domain/authenticator_extended_v1_import.dart';

/// Opaque credentials are the only values accepted by repository/import ports.
/// Concrete FFI/native implementations must never expose their bytes here.
abstract interface class AuthenticatorExtendedV1CredentialHandle {
  bool get isDisposed;

  void dispose();
}

abstract interface class AuthenticatorExtendedV1RepositoryLocator {
  Future<AuthenticatorExtendedV1RepositoryLocation> locate();
}

final class AuthenticatorExtendedV1RepositoryLocation {
  const AuthenticatorExtendedV1RepositoryLocation({
    required this.repositoryId,
    required this.exists,
  });

  final String repositoryId;
  final bool exists;
}

abstract interface class AuthenticatorExtendedV1RepositoryPort {
  Future<AuthenticatorExtendedV1WorkspacePort> create({
    required AuthenticatorExtendedV1CredentialHandle credential,
  });

  Future<AuthenticatorExtendedV1WorkspacePort> unlock({
    required AuthenticatorExtendedV1CredentialHandle credential,
  });
}

abstract interface class AuthenticatorExtendedV1WorkspacePort {
  bool get isClosed;

  AuthenticatorExtendedV1TrustState get trust;

  List<AuthenticatorExtendedV1Account> get accounts;

  Future<AuthenticatorExtendedV1Account> importAccount({
    required AuthenticatorExtendedV1ImportArtifact artifact,
    required String group,
    required String iconKey,
    required bool favorite,
  });

  Future<void> updateAccount({
    required AuthenticatorExtendedV1Account account,
    String? group,
    String? iconKey,
    bool? favorite,
  });

  Future<void> removeAccount(AuthenticatorExtendedV1Account account);

  Future<List<AuthenticatorExtendedV1CodeSnapshot>> refreshTotpCodes({
    required DateTime nowUtc,
    required Set<String> accountIds,
  });

  Future<AuthenticatorExtendedV1CodeSnapshot> consumeHotp({
    required AuthenticatorExtendedV1Account account,
    required DateTime nowUtc,
  });

  Future<void> close();
}

abstract interface class AuthenticatorExtendedV1ImportPort {
  Future<AuthenticatorExtendedV1ImportArtifact?> parseProtectedUri({
    required AuthenticatorExtendedV1CredentialHandle protectedUri,
  });
}

abstract interface class AuthenticatorExtendedV1QrScannerPort {
  bool get isSupported;

  Future<AuthenticatorExtendedV1ImportArtifact?> scan();

  Future<void> stop();

  Future<void> dispose();
}

abstract interface class AuthenticatorExtendedV1ClockPort {
  DateTime get nowUtc;

  int get monotonicMicroseconds;
}
