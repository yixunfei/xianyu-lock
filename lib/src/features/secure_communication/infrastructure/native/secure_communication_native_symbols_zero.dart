import 'dart:ffi';

const _cryptoNativeAssetId =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

@Native<Int32 Function(Pointer<Uint8>, IntPtr)>(
  symbol: 'cvt_secure_communication_zero',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationZero(Pointer<Uint8> output, int length);
