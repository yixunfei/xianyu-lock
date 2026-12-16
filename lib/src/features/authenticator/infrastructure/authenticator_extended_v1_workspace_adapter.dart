import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_authenticator_repository_file_store.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../application/authenticator_extended_v1_ports.dart';
import '../domain/authenticator_extended_v1_account.dart';
import '../domain/authenticator_extended_v1_code.dart';
import '../domain/authenticator_extended_v1_import.dart';
import 'authenticator_extended_v1_repository.dart';
import 'authenticator_extended_v1_store.dart';

/// Bridges the synchronous native extended v1 session to the asynchronous application
/// port and owns the exact-version atomic file commit.
final class AuthenticatorExtendedV1WorkspaceAdapter
    implements AuthenticatorExtendedV1WorkspacePort {
  factory AuthenticatorExtendedV1WorkspaceAdapter({
    required AuthenticatorExtendedV1Session session,
    required AuthenticatorExtendedV1Store store,
    required File file,
    ToolboxAuthenticatorRepositoryFileVersion? version,
  }) => AuthenticatorExtendedV1WorkspaceAdapter._(session, store, file, version);

  AuthenticatorExtendedV1WorkspaceAdapter._(
    this._session,
    this._store,
    this._file,
    this.version,
  );

  final AuthenticatorExtendedV1Session _session;
  final AuthenticatorExtendedV1Store _store;
  final File _file;
  ToolboxAuthenticatorRepositoryFileVersion? version;

  @override
  bool get isClosed => _session.isClosed;

  @override
  AuthenticatorExtendedV1TrustState get trust => AuthenticatorExtendedV1TrustState.trusted;

  @override
  List<AuthenticatorExtendedV1Account> get accounts => _session.accounts();

  @override
  Future<AuthenticatorExtendedV1Account> importAccount({
    required AuthenticatorExtendedV1ImportArtifact artifact,
    required String group,
    required String iconKey,
    required bool favorite,
  }) async => _session.importAccount(
    artifact: artifact,
    group: group,
    iconKey: iconKey,
    favorite: favorite,
  );

  @override
  Future<void> updateAccount({
    required AuthenticatorExtendedV1Account account,
    String? group,
    String? iconKey,
    bool? favorite,
  }) async {
    _session.updateAccount(
      account: account,
      group: group,
      iconKey: iconKey,
      favorite: favorite,
    );
  }

  @override
  Future<void> removeAccount(AuthenticatorExtendedV1Account account) async =>
      _session.remove(account.id);

  @override
  Future<List<AuthenticatorExtendedV1CodeSnapshot>> refreshTotpCodes({
    required DateTime nowUtc,
    required Set<String> accountIds,
  }) async {
    final wanted = accounts
        .where((account) => accountIds.contains(_id(account)))
        .toList();
    return [
      for (final account in wanted)
        if (account.isTotp)
          _session.generateTotpCode(account, timestamp: nowUtc),
    ];
  }

  @override
  Future<AuthenticatorExtendedV1CodeSnapshot> consumeHotp({
    required AuthenticatorExtendedV1Account account,
    required DateTime nowUtc,
  }) async => _session.consumeHotpCode(account, timestamp: nowUtc);

  Future<bool> findDuplicate(AuthenticatorExtendedV1ImportMetadata metadata) async =>
      accounts.any(
        (account) =>
            account.accountName == metadata.accountName &&
            account.issuer == metadata.issuer &&
            account.type == metadata.type,
      );

  Future<void> persist() async {
    final bytes = _session.serializeEncryptedContainer();
    try {
      final result = version == null
          ? await _store.create(file: _file, encryptedContainer: bytes)
          : await _store.update(
              file: _file,
              encryptedContainer: bytes,
              expectedSource: version!,
            );
      version = result.version;
    } finally {
      wipeSensitiveBytes(bytes);
    }
  }

  @override
  Future<void> close() async => _session.dispose();

  String _id(AuthenticatorExtendedV1Account account) =>
      account.id.map((value) => value.toRadixString(16).padLeft(2, '0')).join();
}
