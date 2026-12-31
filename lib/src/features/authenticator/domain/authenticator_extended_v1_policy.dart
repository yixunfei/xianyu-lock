/// Stable product and resource bounds for the Extended Authenticator v1 domain.
///
/// This file deliberately contains no Flutter, filesystem, platform-channel or
/// native-crypto dependency. Infrastructure adapters may use these values when
/// validating decoded records, but the domain remains independently testable.
const String authenticatorExtendedV1RecordMarker =
    'cvt.authenticator.extended.v1';
const String authenticatorExtendedV1FileName = 'accounts_extended_v1.cvtauth';

const int authenticatorExtendedV1MaximumAccounts = 500;
const int authenticatorExtendedV1MaximumIssuerUtf8Bytes = 128;
const int authenticatorExtendedV1MaximumAccountNameUtf8Bytes = 256;
const int authenticatorExtendedV1MaximumGroupUtf8Bytes = 64;
const int authenticatorExtendedV1MaximumIconKeyUtf8Bytes = 64;
const int authenticatorExtendedV1MaximumBase32Utf8Bytes = 2048;
const int authenticatorExtendedV1MaximumImportUriBytes = 8192;

const int authenticatorExtendedV1MinimumDigits = 6;
const int authenticatorExtendedV1MaximumDigits = 8;
const int authenticatorExtendedV1MinimumTotpPeriodSeconds = 1;
const int authenticatorExtendedV1MaximumTotpPeriodSeconds = 300;
const int authenticatorExtendedV1MaximumHotpCounter = 0x7fffffffffffffff;

const int authenticatorExtendedV1MinimumRfcSecretBytes = 16;
