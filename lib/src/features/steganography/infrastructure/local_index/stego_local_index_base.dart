import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';
import 'package:flutter/foundation.dart' show kIsWeb;
import 'package:flutter/services.dart';
import 'package:meta/meta.dart';
import 'package:path_provider/path_provider.dart';

import '../../../../services/toolbox_password_vault_rollback_anchor.dart';
import 'stego_local_index_contracts.dart';

const int stegoIndexMaxEntries = 100;
const int stegoIndexMaxFileBytes = 64 * 1024;
const int stegoIndexMaxDirectoryEntries = 4096;
const int stegoIndexMaxPendingFiles = 64;
const int stegoIndexKeyBytes = 32;
const int stegoIndexProtectedRecordBytes = 136;
const int stegoIndexProtectedMaxChannelBytes = 192;
const int stegoIndexProtectedMaxCasAttempts = 4;
const int stegoIndexProtectedRecordVersion = 1;
const int stegoIndexTokenBytes = 32;
const int stegoIndexNonceBytes = 12;
const int stegoIndexTagBits = 128;
const int stegoIndexHeaderBytes = 31;
const int stegoIndexPayloadBytes =
    10 + (stegoIndexMaxEntries * stegoIndexTokenBytes);
const int stegoIndexMaxGeneration = 0x7fffffffffffffff;

const String stegoIndexSlotAFileName = 'stego_local_index_a.cvti';
const String stegoIndexSlotBFileName = 'stego_local_index_b.cvti';
const String stegoIndexLockFileName = '.stego_local_index.lock';

final RegExp stegoIndexPendingNamePattern = RegExp(
  r'^\.cvt-stego-index-[0-9a-f]{32}\.pending$',
);
final Uint8List stegoIndexProtectedRecordMagic = Uint8List.fromList(
  ascii.encode('CVTSMK01'),
);
final Uint8List stegoIndexProtectedRecordDomainDigest = Uint8List.fromList(
  sha256
      .convert(
        ascii.encode('CVT/Stego/local-index/protected-master-key-record/v1'),
      )
      .bytes,
);
final String stegoIndexProtectedStorageKey = sha256
    .convert(
      ascii.encode(
        'CVT/Stego/local-index/protected-master-key-storage-slot/v1',
      ),
    )
    .toString();
final Uint8List stegoIndexMagic = Uint8List.fromList(ascii.encode('CVTSIDX1'));
final Uint8List stegoIndexTokenMessageDomain = Uint8List.fromList(
  ascii.encode('cipher-vault/stego-local-index/v1/carrier-token\u0000'),
);

Future<void> stegoIndexProcessOperationTail = Future<void>.value();

bool get stegoIndexIsSupportedPlatform =>
    !kIsWeb &&
    stegoIndexPlatformFlagsAreSupported(
      isAndroid: Platform.isAndroid,
      isIOS: Platform.isIOS,
      isMacOS: Platform.isMacOS,
      isWindows: Platform.isWindows,
    );

@visibleForTesting
bool stegoIndexPlatformFlagsAreSupported({
  required bool isAndroid,
  required bool isIOS,
  required bool isMacOS,
  required bool isWindows,
}) => isAndroid || isIOS || isMacOS || isWindows;

Duration stegoIndexPositiveDuration(
  Duration? value,
  Duration fallback,
  String parameterName,
) {
  final resolved = value ?? fallback;
  if (resolved <= Duration.zero) {
    throw ArgumentError.value(value, parameterName, 'must be positive');
  }
  return resolved;
}

@internal
abstract class StegoLocalIndexBase {
  StegoLocalIndexBase({
    ToolboxStegoApplicationSupportDirectoryProvider?
    applicationSupportDirectoryProvider,
    MethodChannel? protectedStoreChannel,
    this.beforePendingOpenForTesting,
    this.afterPendingWriteForTesting,
    Duration? protectedStoreCallBudgetForTesting,
    Duration? fileLockTimeoutForTesting,
    Duration? fileLockRetryDelayForTesting,
    bool? protectedStoreSupportedForTesting,
  }) : stegoIndexApplicationSupportDirectoryProvider =
           applicationSupportDirectoryProvider ??
           getApplicationSupportDirectory,
       stegoIndexProtectedStoreChannel =
           protectedStoreChannel ??
           const MethodChannel(
             ToolboxPasswordVaultRollbackAnchorService.channelName,
           ),
       stegoIndexProtectedStoreSupported =
           protectedStoreSupportedForTesting ??
           (protectedStoreChannel != null || stegoIndexIsSupportedPlatform),
       stegoIndexProtectedStoreCallBudget = stegoIndexPositiveDuration(
         protectedStoreCallBudgetForTesting,
         const Duration(seconds: 3),
         'protectedStoreCallBudgetForTesting',
       ),
       stegoIndexFileLockTimeout = stegoIndexPositiveDuration(
         fileLockTimeoutForTesting,
         const Duration(seconds: 2),
         'fileLockTimeoutForTesting',
       ),
       stegoIndexFileLockRetryDelay = stegoIndexPositiveDuration(
         fileLockRetryDelayForTesting,
         const Duration(milliseconds: 25),
         'fileLockRetryDelayForTesting',
       );

  final ToolboxStegoApplicationSupportDirectoryProvider
  stegoIndexApplicationSupportDirectoryProvider;
  final MethodChannel stegoIndexProtectedStoreChannel;
  final bool stegoIndexProtectedStoreSupported;
  final ToolboxStegoIndexPendingWriteHook? beforePendingOpenForTesting;
  final ToolboxStegoIndexPendingWriteHook? afterPendingWriteForTesting;
  final Duration stegoIndexProtectedStoreCallBudget;
  final Duration stegoIndexFileLockTimeout;
  final Duration stegoIndexFileLockRetryDelay;
  final math.Random stegoIndexSecureRandom = CryptoNativeRandom();
}
