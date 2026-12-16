import 'dart:async';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_content_media_codec_service.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/toolbox_image_to_web_service.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../domain/content_media_export_models.dart';
import '../domain/content_media_limits.dart';

const int _admissionReserveBytes = 16 * 1024 * 1024;
const int _encodeInputCopies = 5;
const int _decodeInputCopies = 2;
const int _keyFileCopies = 3;
const int _decodeEnvelopeAndOutputCopies = 5;
const int _webRetiredCodecReserveBytes = 8 * 1024 * 1024;
const int _ingressReserveBytes = 8 * 1024 * 1024;
const int _uploadReserveBytes = 2 * 1024 * 1024;
const int _exportReserveBytes = 16 * 1024 * 1024;
const int _exportCopies = 3;
const int _audioPreviewReserveBytes = 16 * 1024 * 1024;
const int _audioPreviewCopies = 3;
const Duration _interactionPollInterval = Duration(milliseconds: 10);

int _admissionSequence = 0;

typedef ContentMediaEncodeWorkerForTesting =
    Future<ToolboxContentMediaEncodeResult> Function(Uint8List plainBytes);
typedef ContentMediaDamageWorkerForTesting = Future<Uint8List> Function(
  Uint8List imageBytes,
);
typedef ContentMediaDecodeInspectWorkerForTesting =
    Future<ToolboxContentMediaDecodeDescriptor> Function(Uint8List mediaBytes);
typedef ContentMediaDecodeKdfWorkerForTesting =
    Future<ToolboxContentMediaDecodeResult> Function(
      ToolboxContentMediaDecodeDescriptor descriptor,
      Uint8List? keyFileBytes,
    );
typedef ContentMediaFilePickerForTesting = Future<List<PlatformFile>?> Function(
  bool encodedMedia,
);

ToolboxSecurityWorkSpec buildContentMediaExportWorkSpecForTesting({
  required String operationId,
  required int sourceBytes,
}) => buildContentMediaExportWorkSpec(
  operationId: operationId,
  sourceBytes: sourceBytes,
);

ToolboxSecurityWorkSpec buildContentMediaExportWorkSpec({
  required String operationId,
  required int sourceBytes,
}) {
  validateContentMediaResidentOutputLength(sourceBytes);
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        _exportReserveBytes + sourceBytes * _exportCopies,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildContentMediaAudioPreviewWorkSpecForTesting({
  required String operationId,
  required int sourceBytes,
}) => buildContentMediaAudioPreviewWorkSpec(
  operationId: operationId,
  sourceBytes: sourceBytes,
);

ToolboxSecurityWorkSpec buildContentMediaAudioPreviewWorkSpec({
  required String operationId,
  required int sourceBytes,
}) {
  validateContentMediaResidentOutputLength(sourceBytes);
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        _audioPreviewReserveBytes + sourceBytes * _audioPreviewCopies,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

void validateContentMediaResidentOutputLength(int sourceBytes) {
  if (sourceBytes <= 0 ||
      sourceBytes > ToolboxContentMediaCodecService.maxEncodedMediaBytes) {
    throw const ToolboxContentMediaException(
      'Media output exceeds the resource limit.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
}

Future<ContentMediaExportResultForTesting>
scheduleContentMediaExportForTesting({
  required ToolboxSecurityWorkAdmissionController controller,
  required Uint8List sourceBytes,
  required Future<ContentMediaExportResultForTesting> Function(
    Uint8List exportBytes,
  )
  exportOperation,
  ToolboxSecurityWorkCancellationToken? cancellationToken,
  ContentMediaCopyHooksForTesting? hooks,
  FutureOr<void> Function(ContentMediaExportResultForTesting result)?
  disposeCancelledResult,
}) {
  return scheduleContentMediaExport(
    controller: controller,
    operationId: nextContentMediaAdmissionOperationId('testing-export'),
    sourceBytes: sourceBytes,
    cancellationToken:
        cancellationToken ?? ToolboxSecurityWorkCancellationToken(),
    ensureCurrent: () {},
    exportOperation: exportOperation,
    hooks: hooks,
    disposeCancelledResultForTesting: disposeCancelledResult,
  );
}

Future<ContentMediaExportResultForTesting> scheduleContentMediaExport({
  required ToolboxSecurityWorkAdmissionController controller,
  required String operationId,
  required Uint8List sourceBytes,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required void Function() ensureCurrent,
  required Future<ContentMediaExportResultForTesting> Function(
    Uint8List exportBytes,
  )
  exportOperation,
  ContentMediaCopyHooksForTesting? hooks,
  FutureOr<void> Function(ContentMediaExportResultForTesting result)?
  disposeCancelledResultForTesting,
}) async {
  ContentMediaExportResultForTesting? committedAfterCancellation;
  try {
    return await controller.schedule<ContentMediaExportResultForTesting>(
      spec: buildContentMediaExportWorkSpec(
        operationId: operationId,
        sourceBytes: sourceBytes.length,
      ),
      cancellationToken: cancellationToken,
      body: () async {
        Uint8List? exportBytes;
        try {
          throwIfContentMediaWorkCancelled(cancellationToken);
          ensureCurrent();
          exportBytes = Uint8List.fromList(sourceBytes);
          hooks?.onCopyCreated?.call(exportBytes);
          throwIfContentMediaWorkCancelled(cancellationToken);
          ensureCurrent();
          return await exportOperation(exportBytes);
        } finally {
          wipeSensitiveBytes(exportBytes);
          if (exportBytes != null) {
            hooks?.onCopyWiped?.call(exportBytes);
          }
        }
      },
      disposeCancelledResult: (cancelledResult) async {
        if (cancelledResult.committed) {
          committedAfterCancellation = cancelledResult;
        }
        final disposer = disposeCancelledResultForTesting;
        if (disposer != null) {
          await disposer(cancelledResult);
        }
      },
    );
  } on ToolboxSecurityWorkCancelledException {
    final committed = committedAfterCancellation;
    if (committed != null) {
      return committed;
    }
    rethrow;
  }
}

Future<void> scheduleContentMediaAudioPreviewForTesting({
  required ToolboxSecurityWorkAdmissionController controller,
  required Uint8List sourceBytes,
  required Future<void> Function(Uint8List playbackBytes) startPreview,
  required Future<void> Function() cleanupPreview,
  ToolboxSecurityWorkCancellationToken? cancellationToken,
  ContentMediaCopyHooksForTesting? hooks,
  Duration startTimeout = contentMediaAudioStartTimeout,
}) {
  return scheduleContentMediaAudioPreview(
    controller: controller,
    operationId: nextContentMediaAdmissionOperationId('testing-audio-preview'),
    sourceBytes: sourceBytes,
    cancellationToken:
        cancellationToken ?? ToolboxSecurityWorkCancellationToken(),
    ensureCurrent: () {},
    startPreview: startPreview,
    cleanupPreview: cleanupPreview,
    cleanupPreviewAfterLateStart: cleanupPreview,
    onPreviewReady: null,
    startTimeout: startTimeout,
    hooks: hooks,
  );
}

Future<void> scheduleContentMediaAudioPreview({
  required ToolboxSecurityWorkAdmissionController controller,
  required String operationId,
  required Uint8List sourceBytes,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required void Function() ensureCurrent,
  required Future<void> Function(Uint8List playbackBytes) startPreview,
  required Future<void> Function() cleanupPreview,
  required Future<void> Function() cleanupPreviewAfterLateStart,
  required void Function()? onPreviewReady,
  required Duration startTimeout,
  ContentMediaCopyHooksForTesting? hooks,
}) {
  return controller.schedule<void>(
    spec: buildContentMediaAudioPreviewWorkSpec(
      operationId: operationId,
      sourceBytes: sourceBytes.length,
    ),
    cancellationToken: cancellationToken,
    body: () => _startAdmittedAudioPreview(
      sourceBytes: sourceBytes,
      cancellationToken: cancellationToken,
      ensureCurrent: ensureCurrent,
      startPreview: startPreview,
      cleanupPreview: cleanupPreview,
      cleanupPreviewAfterLateStart: cleanupPreviewAfterLateStart,
      onPreviewReady: onPreviewReady,
      startTimeout: startTimeout,
      hooks: hooks,
    ),
    disposeCancelledResult: (_) => cleanupPreview(),
  );
}

Future<void> _startAdmittedAudioPreview({
  required Uint8List sourceBytes,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required void Function() ensureCurrent,
  required Future<void> Function(Uint8List playbackBytes) startPreview,
  required Future<void> Function() cleanupPreview,
  required Future<void> Function() cleanupPreviewAfterLateStart,
  required void Function()? onPreviewReady,
  required Duration startTimeout,
  ContentMediaCopyHooksForTesting? hooks,
}) async {
  Uint8List? playbackBytes;
  var sourcePreparationStarted = false;
  var sourcePreparationCompleted = false;
  try {
    throwIfContentMediaWorkCancelled(cancellationToken);
    ensureCurrent();
    playbackBytes = Uint8List.fromList(sourceBytes);
    hooks?.onCopyCreated?.call(playbackBytes);
    throwIfContentMediaWorkCancelled(cancellationToken);
    ensureCurrent();
    sourcePreparationStarted = true;
    await _awaitAudioPreviewStart(
      startPreview(playbackBytes),
      cancellationToken: cancellationToken,
      timeout: startTimeout,
      cleanupAfterLateStart: cleanupPreviewAfterLateStart,
    );
    sourcePreparationCompleted = true;
    throwIfContentMediaWorkCancelled(cancellationToken);
    ensureCurrent();
    onPreviewReady?.call();
  } catch (error, stackTrace) {
    if (sourcePreparationCompleted) {
      _wipePlaybackCopy(playbackBytes, hooks);
      playbackBytes = null;
    }
    if (sourcePreparationStarted) {
      await cleanupPreview();
    }
    Error.throwWithStackTrace(error, stackTrace);
  } finally {
    _wipePlaybackCopy(playbackBytes, hooks);
  }
}

Future<void> _awaitAudioPreviewStart(
  Future<void> startFuture, {
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required Duration timeout,
  required Future<void> Function() cleanupAfterLateStart,
}) async {
  var settled = false;
  final observed = startFuture.whenComplete(() => settled = true);
  try {
    await awaitContentMediaCancellableInteraction<void>(
      observed,
      cancellationToken: cancellationToken,
      timeout: timeout,
    );
  } catch (error, stackTrace) {
    if (!settled) {
      unawaited(
        startFuture
            .then<void>(
              (_) => cleanupAfterLateStart(),
              onError: (Object _, StackTrace _) => cleanupAfterLateStart(),
            )
            .catchError((Object _) {}),
      );
    }
    Error.throwWithStackTrace(error, stackTrace);
  }
}

void _wipePlaybackCopy(
  Uint8List? playbackBytes,
  ContentMediaCopyHooksForTesting? hooks,
) {
  if (playbackBytes == null) {
    return;
  }
  wipeSensitiveBytes(playbackBytes);
  hooks?.onCopyWiped?.call(playbackBytes);
}

Future<T> awaitContentMediaCancellableInteractionForTesting<T>(
  Future<T> interaction, {
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required Duration timeout,
}) {
  return awaitContentMediaCancellableInteraction<T>(
    interaction,
    cancellationToken: cancellationToken,
    timeout: timeout,
  );
}

Future<T> awaitContentMediaCancellableInteraction<T>(
  Future<T> interaction, {
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required Duration timeout,
}) {
  if (timeout <= Duration.zero) {
    throw ArgumentError.value(timeout, 'timeout');
  }
  if (cancellationToken.isCancelled) {
    return Future<T>.error(
      const ToolboxSecurityWorkCancelledException(),
      StackTrace.current,
    );
  }
  final completer = Completer<T>();
  Timer? pollTimer;
  Timer? timeoutTimer;
  void finishError(Object error, StackTrace stackTrace) {
    if (!completer.isCompleted) {
      completer.completeError(error, stackTrace);
    }
  }

  interaction.then<void>((value) {
    if (!completer.isCompleted) {
      completer.complete(value);
    }
  }, onError: finishError);
  pollTimer = Timer.periodic(_interactionPollInterval, (_) {
    if (cancellationToken.isCancelled) {
      finishError(
        const ToolboxSecurityWorkCancelledException(),
        StackTrace.current,
      );
    }
  });
  timeoutTimer = Timer(timeout, () {
    finishError(
      TimeoutException('Sensitive platform interaction timed out.'),
      StackTrace.current,
    );
  });
  return completer.future.whenComplete(() {
    pollTimer?.cancel();
    timeoutTimer?.cancel();
  });
}

void throwIfContentMediaWorkCancelled(
  ToolboxSecurityWorkCancellationToken cancellationToken,
) {
  if (cancellationToken.isCancelled) {
    throw const ToolboxSecurityWorkCancelledException();
  }
}

ToolboxSecurityWorkSpec buildContentMediaDamageWorkSpecForTesting({
  required String operationId,
}) => buildContentMediaDamageWorkSpec(operationId: operationId);

ToolboxSecurityWorkSpec buildContentMediaDamageWorkSpec({
  required String operationId,
}) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        ToolboxContentMediaCodecService.maxPngMediaWorkingSetBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildContentMediaWorkSpecForTesting({
  required String operationId,
  required bool decoding,
  required int kdfMemoryBytes,
  required int inputBytes,
  required int estimatedOutputBytes,
  int keyFileBytes = 0,
}) => buildContentMediaWorkSpec(
  operationId: operationId,
  decoding: decoding,
  kdfMemoryBytes: kdfMemoryBytes,
  inputBytes: inputBytes,
  estimatedOutputBytes: estimatedOutputBytes,
  keyFileBytes: keyFileBytes,
);

String nextContentMediaAdmissionOperationId(String action) {
  _admissionSequence += 1;
  return 'content-media-$action-$_admissionSequence';
}

ToolboxSecurityWorkSpec buildContentMediaWorkSpec({
  required String operationId,
  required bool decoding,
  required int kdfMemoryBytes,
  required int inputBytes,
  required int estimatedOutputBytes,
  required int keyFileBytes,
}) {
  if (kdfMemoryBytes <= 0 ||
      inputBytes <= 0 ||
      inputBytes > ToolboxContentMediaCodecService.maxEncodedMediaBytes ||
      estimatedOutputBytes < 0 ||
      estimatedOutputBytes >
          ToolboxContentMediaCodecService.maxEncodedMediaBytes ||
      keyFileBytes < 0 ||
      keyFileBytes > ToolboxCryptoService.maxKeyFileBytes) {
    throw const ToolboxContentMediaException(
      'Media KDF resource estimate is invalid.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  final inputCopies = decoding ? _decodeInputCopies : _encodeInputCopies;
  final decodedPayloadReserve = decoding
      ? 2 * ToolboxContentMediaCodecService.maxMediaEnvelopeBytes
      : 0;
  final outputCopies = decoding ? 0 : estimatedOutputBytes * 2;
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        kdfMemoryBytes +
        _admissionReserveBytes +
        inputBytes * inputCopies +
        decodedPayloadReserve +
        outputCopies +
        keyFileBytes * _keyFileCopies,
    memoryHardBytes: kdfMemoryBytes,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildContentMediaDecodeExtractionWorkSpecForTesting({
  required String operationId,
  required Uint8List mediaBytes,
  required bool webRuntime,
  String? extension,
}) => buildContentMediaDecodeExtractionWorkSpec(
  operationId: operationId,
  mediaBytes: mediaBytes,
  webRuntime: webRuntime,
  extension: extension,
);

ToolboxSecurityWorkSpec buildContentMediaDecodeExtractionWorkSpec({
  required String operationId,
  required Uint8List mediaBytes,
  required bool webRuntime,
  String? extension,
}) {
  final estimate = ToolboxContentMediaCodecService.estimateDecodeExtraction(
    mediaBytes: mediaBytes,
    extension: extension,
  );
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        estimate.workingSetBytes + (webRuntime ? 0 : estimate.mediaBytes),
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildContentMediaDecodeKdfWorkSpecForTesting({
  required String operationId,
  required ToolboxContentMediaDecodeDescriptor descriptor,
  int keyFileBytes = 0,
  required bool webRuntime,
}) => buildContentMediaDecodeKdfWorkSpec(
  operationId: operationId,
  descriptor: descriptor,
  keyFileBytes: keyFileBytes,
  webRuntime: webRuntime,
);

ToolboxSecurityWorkSpec buildContentMediaDecodeKdfWorkSpec({
  required String operationId,
  required ToolboxContentMediaDecodeDescriptor descriptor,
  required int keyFileBytes,
  required bool webRuntime,
}) {
  final kdf = ToolboxContentMediaCodecService()
      .validateDecodeDescriptorResource(descriptor);
  if (keyFileBytes < 0 || keyFileBytes > ToolboxCryptoService.maxKeyFileBytes) {
    throw const ToolboxContentMediaException(
      'Media KDF resource estimate is invalid.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  final retainedCodecBytes = webRuntime
      ? descriptor.stageOneCodecBytes + _webRetiredCodecReserveBytes
      : 0;
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes:
        kdf.estimatedMemoryBytes +
        _admissionReserveBytes +
        descriptor.mediaBytes +
        descriptor.envelopeBytes.length * _decodeEnvelopeAndOutputCopies +
        keyFileBytes * _keyFileCopies +
        retainedCodecBytes,
    memoryHardBytes: kdf.estimatedMemoryBytes,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildContentMediaIngressWorkSpecForTesting({
  required String operationId,
  required int maximumBytes,
}) => buildContentMediaIngressWorkSpec(
  operationId: operationId,
  maximumBytes: maximumBytes,
);

ToolboxSecurityWorkSpec buildContentMediaIngressWorkSpec({
  required String operationId,
  required int maximumBytes,
}) {
  if (maximumBytes <= 0 ||
      maximumBytes > ToolboxContentMediaCodecService.maxEncodedMediaBytes) {
    throw ArgumentError.value(maximumBytes, 'maximumBytes');
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: maximumBytes * 2 + _ingressReserveBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildContentMediaUploadWorkSpecForTesting({
  required String operationId,
  required int imageBytes,
}) => buildContentMediaUploadWorkSpec(
  operationId: operationId,
  imageBytes: imageBytes,
);

ToolboxSecurityWorkSpec buildContentMediaUploadWorkSpec({
  required String operationId,
  required int imageBytes,
}) {
  if (imageBytes <= 0 ||
      imageBytes > ToolboxImageToWebService.maxUguuUploadBytes) {
    throw const FormatException('PNG upload exceeds the size limit.');
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: imageBytes * 3 + _uploadReserveBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec buildContentMediaPublicShareWorkSpec({
  required String operationId,
  required int bytes,
}) {
  if (bytes <= 0 ||
      bytes > ToolboxContentMediaCodecService.maxEncodedMediaBytes) {
    throw const ToolboxContentMediaException(
      'Public share output exceeds the content media resource limit.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    // The output remains resident in the page and is streamed directly by
    // the HTTP client. Reserve one bounded transport copy plus framing rather
    // than charging three complete copies of a large media file.
    estimatedAdditionalPeakBytes: bytes + _uploadReserveBytes,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}
