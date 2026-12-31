import 'dart:convert';
import 'dart:typed_data';

import 'authenticator_extended_v1_policy.dart';

enum AuthenticatorExtendedV1Type { totp, hotp }

enum AuthenticatorExtendedV1Algorithm { sha1, sha256, sha512 }

enum AuthenticatorExtendedV1TrustState { trusted, degraded, readOnly, denied }

/// Display metadata returned after an authenticated workspace is opened.
///
/// The model intentionally contains no seed, URI or native secret handle. A
/// repository adapter may retain those values privately while it owns the
/// authenticated session.
final class AuthenticatorExtendedV1Account {
  AuthenticatorExtendedV1Account({
    required Uint8List id,
    required this.revision,
    required this.type,
    required this.algorithm,
    required this.digits,
    required this.createdAt,
    required this.updatedAt,
    required this.issuer,
    required this.accountName,
    this.periodSeconds,
    this.counter,
    this.group = '',
    this.iconKey = '',
    this.favorite = false,
  }) : _id = Uint8List.fromList(id) {
    _validate();
  }

  final Uint8List _id;
  final int revision;
  final AuthenticatorExtendedV1Type type;
  final AuthenticatorExtendedV1Algorithm algorithm;
  final int digits;
  final DateTime createdAt;
  final DateTime updatedAt;
  final String? issuer;
  final String accountName;
  final int? periodSeconds;
  final int? counter;
  final String group;
  final String iconKey;
  final bool favorite;

  Uint8List get id => Uint8List.fromList(_id);

  String get displayTitle => issuer?.isNotEmpty == true ? issuer! : accountName;

  String get displaySubtitle =>
      issuer?.isNotEmpty == true ? accountName : 'Authenticator account';

  bool get isTotp => type == AuthenticatorExtendedV1Type.totp;

  bool get isHotp => type == AuthenticatorExtendedV1Type.hotp;

  AuthenticatorExtendedV1Account copyWith({
    String? group,
    String? iconKey,
    bool? favorite,
  }) => AuthenticatorExtendedV1Account(
    id: id,
    revision: revision,
    type: type,
    algorithm: algorithm,
    digits: digits,
    createdAt: createdAt,
    updatedAt: updatedAt,
    issuer: issuer,
    accountName: accountName,
    periodSeconds: periodSeconds,
    counter: counter,
    group: group ?? this.group,
    iconKey: iconKey ?? this.iconKey,
    favorite: favorite ?? this.favorite,
  );

  void _validate() {
    if (_id.length != 16 ||
        revision <= 0 ||
        accountName.isEmpty ||
        utf8.encode(accountName).length >
            authenticatorExtendedV1MaximumAccountNameUtf8Bytes ||
        (issuer == null ? 0 : utf8.encode(issuer!).length) >
            authenticatorExtendedV1MaximumIssuerUtf8Bytes ||
        utf8.encode(group).length >
            authenticatorExtendedV1MaximumGroupUtf8Bytes ||
        utf8.encode(iconKey).length >
            authenticatorExtendedV1MaximumIconKeyUtf8Bytes ||
        digits < authenticatorExtendedV1MinimumDigits ||
        digits > authenticatorExtendedV1MaximumDigits ||
        updatedAt.isBefore(createdAt)) {
      throw const FormatException(
        'Extended Authenticator v1 account metadata is invalid.',
      );
    }
    if (isTotp &&
        (periodSeconds == null ||
            periodSeconds! < authenticatorExtendedV1MinimumTotpPeriodSeconds ||
            periodSeconds! > authenticatorExtendedV1MaximumTotpPeriodSeconds ||
            counter != null)) {
      throw const FormatException(
        'Extended Authenticator v1 TOTP metadata is invalid.',
      );
    }
    if (isHotp &&
        (counter == null ||
            counter! < 0 ||
            counter! > authenticatorExtendedV1MaximumHotpCounter ||
            periodSeconds != null)) {
      throw const FormatException(
        'Extended Authenticator v1 HOTP metadata is invalid.',
      );
    }
  }
}
