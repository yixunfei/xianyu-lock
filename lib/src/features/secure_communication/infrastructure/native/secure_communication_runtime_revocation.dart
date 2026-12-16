import 'dart:ffi';

@Native<Void Function()>(
  symbol: 'cvt_secure_communication_runtime_revoke',
  assetId: 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart',
)
external void _revoke();

void revokeSecureCommunicationRuntime() {
  try {
    _revoke();
  } on Object {
    /* An absent native core is already unavailable. */
  }
}
