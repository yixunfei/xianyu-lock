import 'dart:async';
import 'dart:io';
import 'dart:math' as math;

import 'package:meta/meta.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

const int cryptoWriterReadChunkBytes = 64 * 1024;
const int cryptoWriterMaximumPathCodeUnits = 4096;
const int cryptoWriterMaximumDirectorySegments = 8;
const int cryptoWriterMaximumTargetLeafUtf8Bytes = 214;
const int cryptoWriterMaximumUniquePreferredLeafUtf8Bytes = 180;
const int cryptoWriterMaximumReplacementTargetBytes = 384 * 1024 * 1024;

@internal
abstract class CryptoTransactionalWriterBase {
  CryptoTransactionalWriterBase({
    this.beforePendingOpenForTesting,
    this.beforeCommitForTesting,
    this.beforeDisplacementForTesting,
    this.afterChunkWrittenForTesting,
  });

  final FutureOr<void> Function(File pending)? beforePendingOpenForTesting;
  final FutureOr<void> Function(File pending)? beforeCommitForTesting;
  final void Function(File target)? beforeDisplacementForTesting;
  final FutureOr<void> Function(int persistedBytes)?
  afterChunkWrittenForTesting;

  final math.Random cryptoWriterSecureRandom = CryptoNativeRandom();
  final RegExp cryptoWriterWindowsReservedDeviceStem = RegExp(
    r'^(?:COM|LPT)[1-9]$',
  );
  final RegExp cryptoWriterWindowsDriveSegment = RegExp(r'^[A-Za-z]:$');
  final RegExp cryptoWriterPathSeparatorPattern = RegExp(r'[\\/]');
}
