import 'dart:io';

import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';
import 'crypto_file_store_utilities.dart';

@internal
class CryptoWriterReplacementFingerprint {
  const CryptoWriterReplacementFingerprint({
    required this.length,
    required this.sha256,
  });

  final int length;
  final String sha256;
}

@internal
class CryptoWriterReplacementState {
  CryptoWriterReplacementState({required this.target});

  final File target;
  File? staged;
  File? displaced;
  bool committed = false;
}

@internal
typedef CryptoFileStreamOperation =
    Future<ToolboxCryptoFileStreamResult> Function(
      Stream<List<int>> source,
      ToolboxCryptoStreamWriter write,
    );

@internal
class CryptoFileTransactionState {
  CryptoFileTransactionState({
    required this.source,
    required this.target,
    required this.pending,
    required this.sourceStatBefore,
    required this.sourceDigestSink,
    required this.sourceDigestInput,
    required this.sensitivePending,
  });

  final File source;
  final File target;
  final File pending;
  final FileStat sourceStatBefore;
  final FileCryptoDigestSink sourceDigestSink;
  final Sink<List<int>> sourceDigestInput;
  final bool sensitivePending;

  RandomAccessFile? sourceHandle;
  RandomAccessFile? outputHandle;
  bool sourceDigestClosed = false;
  bool promoted = false;
}
