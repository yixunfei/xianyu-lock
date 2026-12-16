import 'dart:async';
import 'dart:io';
import 'dart:math' as math;

import 'package:meta/meta.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import '../../../../services/toolbox_crypto_service.dart';

const int cryptoFileStoreReadChunkBytes = 64 * 1024;

@internal
abstract class CryptoFileStoreBase {
  CryptoFileStoreBase({
    ToolboxCryptoFileStreamService? streamService,
    this.beforePersistedOutputVerification,
    this.beforeSourceRevalidation,
    this.beforePendingOutputOpenForTesting,
  }) : fileCryptoStreamService =
           streamService ?? ToolboxCryptoFileStreamService();

  final ToolboxCryptoFileStreamService fileCryptoStreamService;
  final FutureOr<void> Function(File pending)?
  beforePersistedOutputVerification;
  final FutureOr<void> Function(File source)? beforeSourceRevalidation;
  final FutureOr<void> Function(File pending)?
  beforePendingOutputOpenForTesting;
  final math.Random fileCryptoSecureRandom = CryptoNativeRandom();
}
