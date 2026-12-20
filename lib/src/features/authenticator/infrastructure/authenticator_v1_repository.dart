import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import 'authenticator_v1_index_codec.dart';

const int authenticatorV1MaximumAccounts = 500;
const int authenticatorV1MaximumIssuerUtf8Bytes = 128;
const int authenticatorV1MaximumAccountNameUtf8Bytes = 256;
const int authenticatorV1MaximumBase32Utf8Bytes = 2048;

const int authenticatorV1ExhaustedCounter = 0x7fffffffffffffff;

enum AuthenticatorV1Type { totp, hotp }

final class AuthenticatorV1AccountDraft {
  const AuthenticatorV1AccountDraft({
    required this.type,
    required this.accountName,
    required this.algorithm,
    required this.digits,
    required this.base32Secret,
    this.issuer,
    this.periodSeconds,
    this.counter,
  });

  final AuthenticatorV1Type type;
  final CryptoNativeCredentialHandle? issuer;
  final CryptoNativeCredentialHandle accountName;
  final CryptoNativeHmacAlgorithm algorithm;
  final int digits;
  final int? periodSeconds;
  final int? counter;
  final CryptoNativeCredentialHandle base32Secret;
}

final class AuthenticatorV1Account {
  bool get hotpExhausted =>
      type == AuthenticatorV1Type.hotp &&
      counter == authenticatorV1ExhaustedCounter;

  AuthenticatorV1Account({
    required Uint8List id,
    required this.revision,
    required this.type,
    required this.hasIssuer,
    required this.hasAccountName,
    required this.algorithm,
    required this.digits,
    required this.periodSeconds,
    required this.counter,
    required this.createdAt,
    required this.updatedAt,
  }) : _id = Uint8List.fromList(id);

  final Uint8List _id;
  final int revision;
  final AuthenticatorV1Type type;
  final bool hasIssuer;
  final bool hasAccountName;
  final CryptoNativeHmacAlgorithm algorithm;
  final int digits;
  final int? periodSeconds;
  final int? counter;
  final DateTime createdAt;
  final DateTime updatedAt;

  Uint8List get id => Uint8List.fromList(_id);

  String get publicNumber =>
      _id.take(4).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();

  String get displayLabel => 'Secure account $publicNumber';
}

final class AuthenticatorV1OpenResult {
  const AuthenticatorV1OpenResult({
    required this.session,
    required this.keyProtection,
    required this.workspaceProtection,
  });

  final AuthenticatorV1Session session;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
}

final class AuthenticatorV1Repository {
  const AuthenticatorV1Repository._();

  static const PasswordVaultV1KdfParameters defaultKdf =
      PasswordVaultV1KdfParameters.standard;

  static AuthenticatorV1OpenResult create({
    required CryptoNativeCredentialHandle credential,
    PasswordVaultV1KdfParameters kdf = defaultKdf,
  }) {
    final opened = ToolboxPasswordVaultV1.create(
      primaryCredential: credential,
      kdf: kdf,
    );
    if (opened.view != PasswordVaultV1View.primary) {
      opened.session.dispose();
      throw const FormatException(
        'Authenticator repository opened an invalid view.',
      );
    }
    return _wrap(opened);
  }

  static Future<AuthenticatorV1OpenResult> createAsync({
    required CryptoNativeCredentialHandle credential,
    PasswordVaultV1KdfParameters kdf = defaultKdf,
  }) async {
    final opened = await ToolboxPasswordVaultV1.createAsync(
      primaryCredential: credential,
      kdf: kdf,
    );
    return _wrapAndRequirePrimary(opened);
  }

  static AuthenticatorV1OpenResult unlock({
    required Uint8List encryptedContainer,
    required CryptoNativeCredentialHandle credential,
  }) {
    final opened = ToolboxPasswordVaultV1.unlock(
      encryptedContainer: encryptedContainer,
      credential: credential,
    );
    if (opened.view != PasswordVaultV1View.primary) {
      opened.session.dispose();
      throw const FormatException(
        'Authenticator repository opened an invalid view.',
      );
    }
    final result = _wrap(opened);
    try {
      result.session.accounts();
      return result;
    } catch (_) {
      result.session.dispose();
      rethrow;
    }
  }

  static Future<AuthenticatorV1OpenResult> unlockAsync({
    required Uint8List encryptedContainer,
    required CryptoNativeCredentialHandle credential,
  }) async {
    final opened = await ToolboxPasswordVaultV1.unlockAsync(
      encryptedContainer: encryptedContainer,
      credential: credential,
    );
    final result = _wrapAndRequirePrimary(opened);
    try {
      result.session.accounts();
      return result;
    } catch (_) {
      result.session.dispose();
      rethrow;
    }
  }

  static PasswordVaultV1KdfParameters inspectKdfParameters(
    Uint8List encryptedContainer,
  ) => ToolboxPasswordVaultV1.inspectKdfParameters(encryptedContainer);

  static AuthenticatorV1OpenResult _wrap(PasswordVaultV1OpenResult opened) {
    return AuthenticatorV1OpenResult(
      session: AuthenticatorV1Session._(opened.session),
      keyProtection: opened.keyProtection,
      workspaceProtection: opened.workspaceProtection,
    );
  }

  static AuthenticatorV1OpenResult _wrapAndRequirePrimary(
    PasswordVaultV1OpenResult opened,
  ) {
    if (opened.view != PasswordVaultV1View.primary) {
      opened.session.dispose();
      throw const FormatException(
        'Authenticator repository opened an invalid view.',
      );
    }
    return _wrap(opened);
  }
}

final class AuthenticatorV1Session {
  AuthenticatorV1Session._(this._inner);

  final PasswordVaultV1Session _inner;
  bool _closed = false;

  bool get isClosed => _closed;

  List<AuthenticatorV1Account> accounts() {
    _requireActive();
    final records = decodeAuthenticatorV1Index(
      _inner.authenticatorIndexBytes(),
    );
    if (records.length > authenticatorV1MaximumAccounts) {
      throw const FormatException('Authenticator repository is too large.');
    }
    return List<AuthenticatorV1Account>.unmodifiable(
      records.map(_decodeAccount),
    );
  }

  AuthenticatorV1Account upsert({
    AuthenticatorV1Account? existing,
    required AuthenticatorV1AccountDraft draft,
    DateTime? now,
  }) {
    _requireActive();
    _validateDraft(draft);
    final validationCode = CryptoNative.hotpCredential(
      base32Secret: draft.base32Secret,
      algorithm: draft.algorithm,
      counter: 0,
      digits: draft.digits,
    );
    validationCode.dispose();
    final timestamp = (now ?? DateTime.now()).toUtc();
    final id = _inner.upsertAuthenticatorRecord(
      recordId: existing?.id,
      input: PasswordVaultV1AuthenticatorRecordInput(
        issuer: draft.issuer,
        accountName: draft.accountName,
        accountType: draft.type.index,
        algorithmId: draft.algorithm.id,
        digits: draft.digits,
        movingFactor: draft.type == AuthenticatorV1Type.totp
            ? draft.periodSeconds!
            : draft.counter!,
        createdAtUnixMicros:
            (existing?.createdAt ?? timestamp).microsecondsSinceEpoch,
        updatedAtUnixMicros: timestamp.microsecondsSinceEpoch,
        secret: draft.base32Secret,
      ),
    );
    return accounts().singleWhere((account) => _bytesEqual(account._id, id));
  }

  void remove(Uint8List accountId) {
    _requireActive();
    _inner.removeRecord(accountId);
  }

  CryptoNativeCredentialHandle generateTotp(
    AuthenticatorV1Account account, {
    required DateTime timestamp,
  }) {
    _requireCurrent(account);
    if (account.type != AuthenticatorV1Type.totp) {
      throw ArgumentError.value(account.type, 'account.type');
    }
    final unixSeconds = timestamp.toUtc().millisecondsSinceEpoch ~/ 1000;
    if (unixSeconds < 0) {
      throw ArgumentError.value(timestamp, 'timestamp');
    }
    return _generate(account, unixSeconds ~/ account.periodSeconds!);
  }

  /// Returns a protected duplicate of the seed for metadata-only replacement.
  /// The caller must dispose the handle and must not expose it through a Dart
  /// byte or text conversion path.
  CryptoNativeCredentialHandle retainSeedForUpdate(
    AuthenticatorV1Account account,
  ) {
    _requireCurrent(account);
    return _inner.revealField(account._id, PasswordVaultV1RecordField.secret);
  }

  CryptoNativeCredentialHandle? retainIssuerForUpdate(
    AuthenticatorV1Account account,
  ) {
    _requireCurrent(account);
    if (!account.hasIssuer) {
      return null;
    }
    return _inner.revealField(account._id, PasswordVaultV1RecordField.title);
  }

  CryptoNativeCredentialHandle retainAccountNameForUpdate(
    AuthenticatorV1Account account,
  ) {
    _requireCurrent(account);
    return _inner.revealField(account._id, PasswordVaultV1RecordField.username);
  }

  CryptoNativeCredentialHandle consumeHotp(
    AuthenticatorV1Account account, {
    DateTime? now,
  }) {
    _requireCurrent(account);
    if (account.type != AuthenticatorV1Type.hotp) {
      throw ArgumentError.value(account.type, 'account.type');
    }
    final counter = account.counter!;
    if (counter >= authenticatorV1ExhaustedCounter) {
      throw StateError('Authenticator HOTP counter is exhausted.');
    }
    final seed = _inner.revealField(
      account._id,
      PasswordVaultV1RecordField.secret,
    );
    final issuer = account.hasIssuer
        ? _inner.revealField(account._id, PasswordVaultV1RecordField.title)
        : null;
    final accountName = _inner.revealField(
      account._id,
      PasswordVaultV1RecordField.username,
    );
    CryptoNativeCredentialHandle? code;
    try {
      code = CryptoNative.hotpCredential(
        base32Secret: seed,
        algorithm: account.algorithm,
        counter: counter,
        digits: account.digits,
      );
      final timestamp = (now ?? DateTime.now()).toUtc();
      _inner.upsertAuthenticatorRecord(
        recordId: account._id,
        input: PasswordVaultV1AuthenticatorRecordInput(
          issuer: issuer,
          accountName: accountName,
          accountType: account.type.index,
          algorithmId: account.algorithm.id,
          digits: account.digits,
          movingFactor: counter + 1,
          createdAtUnixMicros: account.createdAt.microsecondsSinceEpoch,
          updatedAtUnixMicros: timestamp.microsecondsSinceEpoch,
          secret: seed,
        ),
      );
      final result = code;
      code = null;
      return result;
    } finally {
      code?.dispose();
      accountName.dispose();
      issuer?.dispose();
      seed.dispose();
    }
  }

  Uint8List serializeEncryptedContainer() {
    _requireActive();
    return _inner.serializeEncryptedContainer();
  }

  Future<Uint8List> serializeEncryptedContainerAsync() {
    _requireActive();
    return _inner.serializeEncryptedContainerAsync();
  }

  PasswordVaultV1Lineage lineage() {
    _requireActive();
    return _inner.lineage();
  }

  CryptoNativeMemoryProtection rewrapCredential(
    CryptoNativeCredentialHandle credential,
  ) {
    _requireActive();
    return _inner.rewrapCredential(credential);
  }

  void dispose() {
    if (_closed) {
      return;
    }
    _closed = true;
    _inner.dispose();
  }

  CryptoNativeCredentialHandle _generate(
    AuthenticatorV1Account account,
    int counter,
  ) {
    final seed = _inner.revealField(
      account._id,
      PasswordVaultV1RecordField.secret,
    );
    try {
      return CryptoNative.hotpCredential(
        base32Secret: seed,
        algorithm: account.algorithm,
        counter: counter,
        digits: account.digits,
      );
    } finally {
      seed.dispose();
    }
  }

  void _requireCurrent(AuthenticatorV1Account account) {
    _requireActive();
    final current = accounts().where(
      (candidate) => _bytesEqual(candidate._id, account._id),
    );
    if (current.length != 1 || current.single.revision != account.revision) {
      throw StateError('Authenticator account metadata is stale.');
    }
  }

  AuthenticatorV1Account _decodeAccount(AuthenticatorV1IndexEntry record) {
    final type = AuthenticatorV1Type.values[record.accountType];
    final algorithm = _algorithmFromId(record.algorithmId);
    final account = AuthenticatorV1Account(
      id: record.id,
      revision: record.revision,
      type: type,
      hasIssuer: record.hasIssuer,
      hasAccountName: record.hasAccountName,
      algorithm: algorithm,
      digits: record.digits,
      periodSeconds: type == AuthenticatorV1Type.totp
          ? record.movingFactor
          : null,
      counter: type == AuthenticatorV1Type.hotp ? record.movingFactor : null,
      createdAt: DateTime.fromMicrosecondsSinceEpoch(
        record.createdAtUnixMicros,
        isUtc: true,
      ),
      updatedAt: DateTime.fromMicrosecondsSinceEpoch(
        record.updatedAtUnixMicros,
        isUtc: true,
      ),
    );
    _validateAccount(account);
    return account;
  }

  void _validateDraft(AuthenticatorV1AccountDraft draft) {
    if (draft.accountName.utf8Length <= 0 ||
        draft.accountName.utf8Length >
            authenticatorV1MaximumAccountNameUtf8Bytes ||
        (draft.issuer != null &&
            draft.issuer!.utf8Length > authenticatorV1MaximumIssuerUtf8Bytes) ||
        draft.base32Secret.utf8Length <= 0 ||
        draft.base32Secret.utf8Length > authenticatorV1MaximumBase32Utf8Bytes ||
        draft.digits < 6 ||
        draft.digits > 8 ||
        !_supportedAlgorithm(draft.algorithm) ||
        (draft.type == AuthenticatorV1Type.totp &&
            (draft.periodSeconds == null ||
                draft.periodSeconds! <= 0 ||
                draft.periodSeconds! > 300 ||
                draft.counter != null)) ||
        (draft.type == AuthenticatorV1Type.hotp &&
            (draft.counter == null ||
                draft.counter! < 0 ||
                draft.counter! >= authenticatorV1ExhaustedCounter ||
                draft.periodSeconds != null))) {
      throw ArgumentError('Authenticator account input is invalid.');
    }
  }

  void _validateAccount(AuthenticatorV1Account account) {
    if (account.revision <= 0 ||
        !account.hasAccountName ||
        account.digits < 6 ||
        account.digits > 8 ||
        !_supportedAlgorithm(account.algorithm) ||
        account.updatedAt.isBefore(account.createdAt) ||
        (account.type == AuthenticatorV1Type.totp &&
            (account.periodSeconds == null ||
                account.periodSeconds! <= 0 ||
                account.periodSeconds! > 300 ||
                account.counter != null)) ||
        (account.type == AuthenticatorV1Type.hotp &&
            (account.counter == null ||
                account.counter! < 0 ||
                account.counter! > authenticatorV1ExhaustedCounter ||
                account.periodSeconds != null))) {
      throw const FormatException('Authenticator account metadata is invalid.');
    }
  }

  CryptoNativeHmacAlgorithm _algorithmFromId(int id) {
    final matches = CryptoNativeHmacAlgorithm.values.where(
      (algorithm) => algorithm.id == id && _supportedAlgorithm(algorithm),
    );
    if (matches.length != 1) {
      throw const FormatException('Authenticator algorithm is invalid.');
    }
    return matches.single;
  }

  bool _supportedAlgorithm(CryptoNativeHmacAlgorithm algorithm) =>
      algorithm == CryptoNativeHmacAlgorithm.sha1 ||
      algorithm == CryptoNativeHmacAlgorithm.sha256 ||
      algorithm == CryptoNativeHmacAlgorithm.sha512;

  void _requireActive() {
    if (_closed) {
      throw StateError('Authenticator repository session is closed.');
    }
  }
}

bool _bytesEqual(Uint8List left, Uint8List right) {
  if (left.length != right.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}
