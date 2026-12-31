import 'dart:typed_data';
import 'dart:convert';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import '../domain/authenticator_extended_v1_account.dart';
import '../domain/authenticator_extended_v1_code.dart';
import '../domain/authenticator_extended_v1_import.dart';
import '../domain/authenticator_extended_v1_policy.dart';
import 'authenticator_extended_v1_index_codec.dart';

final class AuthenticatorExtendedV1NativeSeedHandle
    implements AuthenticatorExtendedV1SeedHandle {
  AuthenticatorExtendedV1NativeSeedHandle(
    CryptoNativeCredentialHandle credential,
  ) : _credential = credential;

  CryptoNativeCredentialHandle? _credential;

  @override
  bool get isDisposed => _credential == null;

  CryptoNativeCredentialHandle takeCredential() {
    final credential = _credential;
    if (credential == null) {
      throw StateError('Extended Authenticator v1 seed handle is disposed.');
    }
    _credential = null;
    return credential;
  }

  @override
  void dispose() {
    final credential = _credential;
    _credential = null;
    credential?.dispose();
  }
}

final class AuthenticatorExtendedV1OpenResult {
  const AuthenticatorExtendedV1OpenResult({
    required this.session,
    required this.keyProtection,
    required this.workspaceProtection,
  });

  final AuthenticatorExtendedV1Session session;
  final CryptoNativeMemoryProtection keyProtection;
  final CryptoNativeMemoryProtection workspaceProtection;
}

final class AuthenticatorExtendedV1Repository {
  const AuthenticatorExtendedV1Repository._();

  static const PasswordVaultV1KdfParameters defaultKdf =
      PasswordVaultV1KdfParameters.standard;

  static AuthenticatorExtendedV1OpenResult create({
    required CryptoNativeCredentialHandle credential,
    PasswordVaultV1KdfParameters kdf = defaultKdf,
  }) {
    final opened = ToolboxPasswordVaultV1.create(
      primaryCredential: credential,
      kdf: kdf,
    );
    return _wrap(opened);
  }

  static AuthenticatorExtendedV1OpenResult unlock({
    required Uint8List encryptedContainer,
    required CryptoNativeCredentialHandle credential,
  }) {
    final opened = ToolboxPasswordVaultV1.unlock(
      encryptedContainer: encryptedContainer,
      credential: credential,
    );
    final result = _wrap(opened);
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

  static AuthenticatorExtendedV1OpenResult _wrap(
    PasswordVaultV1OpenResult opened,
  ) {
    if (opened.view != PasswordVaultV1View.primary) {
      opened.session.dispose();
      throw const FormatException(
        'Extended Authenticator v1 repository opened an invalid view.',
      );
    }
    return AuthenticatorExtendedV1OpenResult(
      session: AuthenticatorExtendedV1Session._(opened.session),
      keyProtection: opened.keyProtection,
      workspaceProtection: opened.workspaceProtection,
    );
  }
}

final class AuthenticatorExtendedV1Session {
  AuthenticatorExtendedV1Session._(this._inner);

  final PasswordVaultV1Session _inner;
  bool _closed = false;

  bool get isClosed => _closed;

  List<AuthenticatorExtendedV1Account> accounts() {
    _requireActive();
    final records = decodeAuthenticatorExtendedV1Index(
      _inner.authenticatorExtendedV1IndexBytes(),
    );
    if (records.length > authenticatorExtendedV1MaximumAccounts) {
      throw const FormatException(
        'Extended Authenticator v1 repository is too large.',
      );
    }
    return records;
  }

  AuthenticatorExtendedV1Account importAccount({
    required AuthenticatorExtendedV1ImportArtifact artifact,
    String group = '',
    String iconKey = '',
    bool favorite = false,
    DateTime? now,
  }) {
    _requireActive();
    final metadata = artifact.metadata;
    final seedHandle = artifact.takeSeed();
    if (seedHandle is! AuthenticatorExtendedV1NativeSeedHandle) {
      seedHandle.dispose();
      throw ArgumentError.value(seedHandle, 'artifact.seed');
    }
    final seed = seedHandle.takeCredential();
    try {
      final timestamp = (now ?? DateTime.now()).toUtc();
      final id = _upsert(
        metadata: metadata,
        seed: seed,
        group: group,
        iconKey: iconKey,
        favorite: favorite,
        createdAt: timestamp,
        updatedAt: timestamp,
      );
      return _find(id);
    } finally {
      seed.dispose();
    }
  }

  AuthenticatorExtendedV1Account updateAccount({
    required AuthenticatorExtendedV1Account account,
    String? group,
    String? iconKey,
    bool? favorite,
    DateTime? now,
  }) {
    _requireCurrent(account);
    final groupValue = group ?? account.group;
    final iconValue = iconKey ?? account.iconKey;
    final timestamp = (now ?? DateTime.now()).toUtc();
    CryptoNativeCredentialHandle? seed;
    CryptoNativeCredentialHandle? issuer;
    CryptoNativeCredentialHandle? accountName;
    CryptoNativeCredentialHandle? groupHandle;
    CryptoNativeCredentialHandle? iconHandle;
    try {
      seed = _inner.revealField(account.id, PasswordVaultV1RecordField.secret);
      issuer = _optionalField(account, PasswordVaultV1RecordField.title);
      accountName = _inner.revealField(
        account.id,
        PasswordVaultV1RecordField.username,
      );
      groupHandle = _displayCredential(groupValue, 64);
      iconHandle = _displayCredential(iconValue, 64);
      final id = _inner.upsertAuthenticatorExtendedV1Record(
        recordId: account.id,
        input: PasswordVaultV1AuthenticatorExtendedV1RecordInput(
          issuer: issuer,
          accountName: accountName,
          accountType: account.type.index,
          algorithmId: _algorithmId(account.algorithm),
          digits: account.digits,
          movingFactor: account.periodSeconds ?? account.counter!,
          createdAtUnixMicros: account.createdAt.microsecondsSinceEpoch,
          updatedAtUnixMicros: timestamp.microsecondsSinceEpoch,
          group: groupHandle,
          iconKey: iconHandle,
          favorite: favorite ?? account.favorite,
          secret: seed,
        ),
      );
      return _find(id);
    } finally {
      iconHandle?.dispose();
      groupHandle?.dispose();
      accountName?.dispose();
      issuer?.dispose();
      seed?.dispose();
    }
  }

  void remove(Uint8List accountId) {
    _requireActive();
    _inner.removeRecord(accountId);
  }

  CryptoNativeCredentialHandle generateTotpCredential(
    AuthenticatorExtendedV1Account account, {
    required DateTime timestamp,
  }) {
    _requireCurrent(account);
    if (!account.isTotp) {
      throw ArgumentError.value(account.type, 'account.type');
    }
    final micros = timestamp.microsecondsSinceEpoch;
    final seconds = micros ~/ Duration.microsecondsPerSecond;
    if (micros < 0) {
      throw ArgumentError.value(timestamp, 'timestamp');
    }
    final seed = _inner.revealField(
      account.id,
      PasswordVaultV1RecordField.secret,
    );
    try {
      return CryptoNative.hotpCredential(
        base32Secret: seed,
        algorithm: _nativeAlgorithm(account.algorithm),
        counter: seconds ~/ account.periodSeconds!,
        digits: account.digits,
      );
    } finally {
      seed.dispose();
    }
  }

  AuthenticatorExtendedV1CodeSnapshot generateTotpCode(
    AuthenticatorExtendedV1Account account, {
    required DateTime timestamp,
  }) {
    _requireCurrent(account);
    if (!account.isTotp) {
      throw ArgumentError.value(account.type, 'account.type');
    }
    final now = timestamp.toUtc();
    final unixSeconds =
        now.microsecondsSinceEpoch ~/ Duration.microsecondsPerSecond;
    if (now.microsecondsSinceEpoch < 0) {
      throw ArgumentError.value(timestamp, 'timestamp');
    }
    final period = account.periodSeconds!;
    final counter = unixSeconds ~/ period;
    final bytes = _inner.authenticatorExtendedV1CodeBytes(
      recordId: account.id,
      counter: counter,
    );
    try {
      final code = utf8.decode(bytes);
      final expiresAt = DateTime.fromMillisecondsSinceEpoch(
        (counter + 1) * period * 1000,
        isUtc: true,
      );
      final secondsRemaining =
          ((expiresAt.difference(now).inMicroseconds + 999999) ~/ 1000000)
              .clamp(0, period);
      return AuthenticatorExtendedV1CodeSnapshot(
        accountId: account.id,
        code: code,
        counter: counter,
        generatedAt: now,
        expiresAt: expiresAt,
        secondsRemaining: secondsRemaining,
      );
    } finally {
      wipeSensitiveBytes(bytes);
    }
  }

  AuthenticatorExtendedV1CodeSnapshot consumeHotpCode(
    AuthenticatorExtendedV1Account account, {
    required DateTime timestamp,
  }) {
    _requireCurrent(account);
    if (!account.isHotp) {
      throw ArgumentError.value(account.type, 'account.type');
    }
    final counter = account.counter!;
    if (counter >= authenticatorExtendedV1MaximumHotpCounter) {
      throw StateError('Extended Authenticator v1 HOTP counter is exhausted.');
    }
    final now = timestamp.toUtc();
    CryptoNativeCredentialHandle? seed;
    CryptoNativeCredentialHandle? issuer;
    CryptoNativeCredentialHandle? accountName;
    CryptoNativeCredentialHandle? group;
    CryptoNativeCredentialHandle? iconKey;
    Uint8List? codeBytes;
    try {
      seed = _inner.revealField(account.id, PasswordVaultV1RecordField.secret);
      issuer = _optionalField(account, PasswordVaultV1RecordField.title);
      accountName = _inner.revealField(
        account.id,
        PasswordVaultV1RecordField.username,
      );
      group = _displayCredential(account.group, 64);
      iconKey = _displayCredential(account.iconKey, 64);
      codeBytes = _inner.authenticatorExtendedV1CodeBytes(
        recordId: account.id,
        counter: counter,
      );
      final id = _inner.upsertAuthenticatorExtendedV1Record(
        recordId: account.id,
        input: PasswordVaultV1AuthenticatorExtendedV1RecordInput(
          issuer: issuer,
          accountName: accountName,
          accountType: account.type.index,
          algorithmId: _algorithmId(account.algorithm),
          digits: account.digits,
          movingFactor: counter + 1,
          createdAtUnixMicros: account.createdAt.microsecondsSinceEpoch,
          updatedAtUnixMicros: now.microsecondsSinceEpoch,
          group: group,
          iconKey: iconKey,
          favorite: account.favorite,
          secret: seed,
        ),
      );
      final code = utf8.decode(codeBytes);
      return AuthenticatorExtendedV1CodeSnapshot(
        accountId: id,
        code: code,
        counter: counter,
        generatedAt: now,
        expiresAt: now.add(const Duration(seconds: 30)),
        secondsRemaining: 30,
      );
    } finally {
      wipeSensitiveBytes(codeBytes);
      iconKey?.dispose();
      group?.dispose();
      accountName?.dispose();
      issuer?.dispose();
      seed?.dispose();
    }
  }

  Uint8List serializeEncryptedContainer() {
    _requireActive();
    return _inner.serializeEncryptedContainer();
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

  Uint8List _upsert({
    required AuthenticatorExtendedV1ImportMetadata metadata,
    required CryptoNativeCredentialHandle seed,
    required String group,
    required String iconKey,
    required bool favorite,
    required DateTime createdAt,
    required DateTime updatedAt,
  }) {
    _validateImportMetadata(metadata, group, iconKey);
    CryptoNativeCredentialHandle? issuer;
    CryptoNativeCredentialHandle? accountName;
    CryptoNativeCredentialHandle? groupHandle;
    CryptoNativeCredentialHandle? iconHandle;
    try {
      issuer = metadata.issuer == null
          ? null
          : _displayCredential(metadata.issuer!, 128);
      accountName = _displayCredential(metadata.accountName, 256);
      groupHandle = _displayCredential(group, 64);
      iconHandle = _displayCredential(iconKey, 64);
      return _inner.upsertAuthenticatorExtendedV1Record(
        input: PasswordVaultV1AuthenticatorExtendedV1RecordInput(
          issuer: issuer,
          accountName: accountName,
          accountType: metadata.type.index,
          algorithmId: _algorithmId(metadata.algorithm),
          digits: metadata.digits,
          movingFactor: metadata.periodSeconds ?? metadata.counter!,
          createdAtUnixMicros: createdAt.microsecondsSinceEpoch,
          updatedAtUnixMicros: updatedAt.microsecondsSinceEpoch,
          group: groupHandle,
          iconKey: iconHandle,
          favorite: favorite,
          secret: seed,
        ),
      );
    } finally {
      iconHandle?.dispose();
      groupHandle?.dispose();
      accountName?.dispose();
      issuer?.dispose();
    }
  }

  AuthenticatorExtendedV1Account _find(Uint8List id) {
    return accounts().singleWhere((account) => _bytesEqual(account.id, id));
  }

  CryptoNativeCredentialHandle? _optionalField(
    AuthenticatorExtendedV1Account account,
    PasswordVaultV1RecordField field,
  ) => account.issuer == null ? null : _inner.revealField(account.id, field);

  CryptoNativeCredentialHandle _displayCredential(String value, int maximum) =>
      CryptoNative.createDisplayCredential(value, maximumUtf8Bytes: maximum);

  void _validateImportMetadata(
    AuthenticatorExtendedV1ImportMetadata metadata,
    String group,
    String iconKey,
  ) {
    if (metadata.seedByteLength <= 0 ||
        metadata.seedByteLength >
            authenticatorExtendedV1MaximumBase32Utf8Bytes ||
        metadata.accountName.isEmpty ||
        (metadata.issuer != null &&
            utf8.encode(metadata.issuer!).length >
                authenticatorExtendedV1MaximumIssuerUtf8Bytes) ||
        utf8.encode(metadata.accountName).length >
            authenticatorExtendedV1MaximumAccountNameUtf8Bytes ||
        metadata.digits < authenticatorExtendedV1MinimumDigits ||
        metadata.digits > authenticatorExtendedV1MaximumDigits ||
        utf8.encode(group).length >
            authenticatorExtendedV1MaximumGroupUtf8Bytes ||
        utf8.encode(iconKey).length >
            authenticatorExtendedV1MaximumIconKeyUtf8Bytes ||
        metadata.type == AuthenticatorExtendedV1Type.totp &&
            (metadata.periodSeconds == null ||
                metadata.periodSeconds! <
                    authenticatorExtendedV1MinimumTotpPeriodSeconds ||
                metadata.periodSeconds! >
                    authenticatorExtendedV1MaximumTotpPeriodSeconds ||
                metadata.counter != null) ||
        metadata.type == AuthenticatorExtendedV1Type.hotp &&
            (metadata.counter == null ||
                metadata.counter! < 0 ||
                metadata.counter! > authenticatorExtendedV1MaximumHotpCounter ||
                metadata.periodSeconds != null)) {
      throw const FormatException(
        'Extended Authenticator v1 import metadata is invalid.',
      );
    }
  }

  int _algorithmId(AuthenticatorExtendedV1Algorithm algorithm) =>
      switch (algorithm) {
        AuthenticatorExtendedV1Algorithm.sha256 => 0,
        AuthenticatorExtendedV1Algorithm.sha512 => 1,
        AuthenticatorExtendedV1Algorithm.sha1 => 2,
      };

  CryptoNativeHmacAlgorithm _nativeAlgorithm(
    AuthenticatorExtendedV1Algorithm algorithm,
  ) => switch (algorithm) {
    AuthenticatorExtendedV1Algorithm.sha1 => CryptoNativeHmacAlgorithm.sha1,
    AuthenticatorExtendedV1Algorithm.sha256 => CryptoNativeHmacAlgorithm.sha256,
    AuthenticatorExtendedV1Algorithm.sha512 => CryptoNativeHmacAlgorithm.sha512,
  };

  void _requireCurrent(AuthenticatorExtendedV1Account account) {
    _requireActive();
    final current = accounts().where(
      (candidate) => _bytesEqual(candidate.id, account.id),
    );
    if (current.length != 1 || current.single.revision != account.revision) {
      throw StateError('Extended Authenticator v1 account metadata is stale.');
    }
  }

  void _requireActive() {
    if (_closed) {
      throw StateError(
        'Extended Authenticator v1 repository session is closed.',
      );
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
