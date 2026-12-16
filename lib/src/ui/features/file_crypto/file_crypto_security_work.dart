import 'file_crypto_page_dependencies.dart';

final List<CryptoToolOption<ToolboxCryptoAlgorithm>>
fileCryptoAlgorithmOptions = fileCryptoAlgorithmChoices
    .map(
      (choice) => CryptoToolOption<ToolboxCryptoAlgorithm>(
        value: choice.value,
        labelKey: choice.labelKey,
      ),
    )
    .toList(growable: false);

const List<ToolboxCryptoCascadeCipher> fileCryptoCascadeOptions =
    fileCryptoCascadeChoices;

const int fileCryptoBytesPerMiB = 1024 * 1024;

int? parseFileCryptoFixedTargetMiB(String input) {
  final normalized = input.trim();
  if (!RegExp(r'^[1-9][0-9]*$').hasMatch(normalized)) {
    return null;
  }
  final targetMiB = int.tryParse(normalized);
  final maximumMiB =
      ToolboxCryptoService.maxEnvelopeBytes ~/ fileCryptoBytesPerMiB;
  if (targetMiB == null || targetMiB > maximumMiB) {
    return null;
  }
  return targetMiB * fileCryptoBytesPerMiB;
}

@visibleForTesting
int? parseFileCryptoFixedTargetMiBForTesting(String input) =>
    parseFileCryptoFixedTargetMiB(input);

int? parseFileCryptoMaximumCoverChunks(String input) {
  final normalized = input.trim();
  if (!RegExp(r'^(?:0|[1-9][0-9]*)$').hasMatch(normalized)) {
    return null;
  }
  final value = int.tryParse(normalized);
  if (value == null ||
      value > ToolboxCryptoFileStreamService.maxRandomCoverChunks) {
    return null;
  }
  return value;
}

@visibleForTesting
int? parseFileCryptoMaximumCoverChunksForTesting(String input) =>
    parseFileCryptoMaximumCoverChunks(input);

int? parseFileCryptoDerivedKeyMaterialBits(String input) {
  final normalized = input.trim();
  if (!RegExp(r'^[1-9][0-9]*$').hasMatch(normalized)) {
    return null;
  }
  final value = int.tryParse(normalized);
  if (value == null ||
      value < ToolboxCryptoFileStreamService.minDerivedKeyMaterialBits ||
      value > ToolboxCryptoFileStreamService.maxDerivedKeyMaterialBits) {
    return null;
  }
  return value;
}

@visibleForTesting
int? parseFileCryptoDerivedKeyMaterialBitsForTesting(String input) =>
    parseFileCryptoDerivedKeyMaterialBits(input);

@visibleForTesting
Future<Uint8List> runFileCryptoMemoryEncryptWorkerForTesting({
  required Uint8List plainBytes,
  required ToolboxCryptoAlgorithm algorithm,
  required CryptoNativeCredentialHandle credential,
  List<ToolboxCryptoCascadeCipher>? cascade,
  ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
  ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
  int derivedKeyMaterialBits = 256,
}) async {
  final ownedPlain = Uint8List.fromList(plainBytes);
  final request = FileStreamCryptoEncryptRequest(
    sourcePath: null,
    plainBytes: ownedPlain,
    sourceLength: ownedPlain.length,
    targetPath: null,
    algorithm: algorithm,
    cascade: cascade == null
        ? null
        : List<ToolboxCryptoCascadeCipher>.unmodifiable(cascade),
    strength: strength,
    credential: credential,
    keyFileBytes: null,
    fileName: 'worker-test.bin',
    keyBits: keyBits,
    derivedKeyMaterialBits: derivedKeyMaterialBits,
    paddingPolicy: ToolboxCryptoFilePaddingPolicy.compact,
    fixedTargetBytes: null,
    maximumRandomCoverChunks: 0,
  );
  final result = await runFileStreamCryptoEncrypt(request);
  final output = result.outputBytes;
  if (output == null || result.outputPath != null) {
    wipeCryptoBytes(output);
    throw StateError('Memory File Crypto worker returned an invalid result.');
  }
  return output;
}

Future<ToolboxCryptoCombinedKeyFileResult> scheduleGeneratedFileCryptoKeyFile({
  required ToolboxSecurityWorkAdmissionController controller,
  required String operationId,
  required int length,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required VoidCallback ensureCurrent,
  required ToolboxCryptoKeyFileResult Function() generator,
  FileCryptoAdmissionHooksForTesting? hooks,
}) {
  if (length < ToolboxCryptoService.minKeyFileBytes ||
      length > ToolboxCryptoService.maxKeyFileBytes) {
    throw ArgumentError.value(length, 'length');
  }
  return controller.schedule<ToolboxCryptoCombinedKeyFileResult>(
    spec: buildKeyFileGenerationWorkSpec(
      operationId: operationId,
      length: length,
    ),
    cancellationToken: cancellationToken,
    body: () async {
      ToolboxCryptoKeyFileResult? generated;
      ToolboxCryptoCombinedKeyFileResult? completed;
      var handedOff = false;
      List<ToolboxCryptoKeyFileInput> entries =
          const <ToolboxCryptoKeyFileInput>[];

      void checkpoint() {
        if (cancellationToken.isCancelled) {
          throw const ToolboxSecurityWorkCancelledException();
        }
        ensureCurrent();
      }

      try {
        checkpoint();
        generated = generator();
        hooks?.onGeneratedKeyFile?.call(generated.bytes);
        checkpoint();
        if (generated.bytes.length != length || generated.length != length) {
          throw const ToolboxCryptoException('Generated key file is invalid.');
        }
        entries = <ToolboxCryptoKeyFileInput>[
          ToolboxCryptoKeyFileInput(
            name: generated.fileName,
            bytes: generated.bytes,
          ),
        ];
        checkpoint();
        final request = List<ToolboxCryptoKeyFileInput>.of(entries);
        hooks?.onRequestConstructed?.call();
        checkpoint();
        hooks?.onWorkerInvoked?.call();
        final combined = await compute(runCryptoKeyFileCombine, request);
        completed = combined;
        checkpoint();
        hooks?.onKeyFileCombined?.call(combined.bytes);
        handedOff = true;
        return combined;
      } finally {
        // `ToolboxCryptoKeyFileInput` takes its own copy. Wipe both that copy
        // and the RNG result on every success, cancellation, and error path.
        wipeCryptoKeyFileInputs(entries);
        wipeCryptoBytes(generated?.bytes);
        if (!handedOff) {
          wipeCryptoBytes(completed?.bytes);
        }
      }
    },
    disposeCancelledResult: (cancelled) {
      wipeCryptoBytes(cancelled.bytes);
    },
  );
}

Future<ToolboxCryptoCombinedKeyFileResult> scheduleFileCryptoKeyFileCombine({
  required ToolboxSecurityWorkAdmissionController controller,
  required String operationId,
  required List<ToolboxCryptoKeyFileInput> entries,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  FileCryptoAdmissionHooksForTesting? hooks,
}) {
  return controller.schedule<ToolboxCryptoCombinedKeyFileResult>(
    spec: buildCryptoKeyFileCombineWorkSpec(
      operationId: operationId,
      entries: entries,
    ),
    cancellationToken: cancellationToken,
    body: () async {
      if (cancellationToken.isCancelled) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      // The request-list copy is deliberately created only after the root
      // controller has reserved the CPU slot and transient-memory budget.
      final request = List<ToolboxCryptoKeyFileInput>.of(entries);
      hooks?.onRequestConstructed?.call();
      if (cancellationToken.isCancelled) {
        throw const ToolboxSecurityWorkCancelledException();
      }
      hooks?.onWorkerInvoked?.call();
      final combined = await compute(runCryptoKeyFileCombine, request);
      try {
        hooks?.onKeyFileCombined?.call(combined.bytes);
        return combined;
      } on Object {
        wipeCryptoBytes(combined.bytes);
        rethrow;
      }
    },
    disposeCancelledResult: (cancelled) {
      wipeCryptoBytes(cancelled.bytes);
    },
  );
}
