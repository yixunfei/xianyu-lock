import 'dart:async';

import '../../../../services/toolbox_veracrypt_service.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import 'veracrypt_create_worker_request.dart';

final class VeraCryptCreateWorkerOperation {
  VeraCryptCreateWorkerOperation._({
    required this.result,
    required this._cancel,
  });

  final Future<ToolboxVeraCryptCreateFileResult> result;
  final void Function() _cancel;
  bool _cancelled = false;

  void cancel() {
    if (_cancelled) {
      return;
    }
    _cancelled = true;
    _cancel();
  }
}

final class VeraCryptCreateWorker {
  const VeraCryptCreateWorker();

  Future<VeraCryptCreateWorkerOperation> start({
    required ToolboxVeraCryptCreateFileRequest request,
    ToolboxVeraCryptCreateProgressCallback? onProgress,
  }) async {
    final outer = request.credential.duplicate();
    CryptoNativeCredentialHandle? hidden;
    try {
      hidden = request.hiddenVolume?.credential.duplicate();
    } on Object {
      outer.dispose();
      rethrow;
    }
    final cancellation = ToolboxVeraCryptCreateCancellationToken();
    final ToolboxVeraCryptCreateFileRequest snapshot;
    try {
      snapshot = veraCryptCreateWorkerRequest(request, outer, hidden);
    } on Object {
      outer.dispose();
      hidden?.dispose();
      rethrow;
    }

    // Return the cancellation control before starting work. All Dart handles
    // stay on this isolate; native KDF, encryption and bulk I/O are polled.
    final result = Future<ToolboxVeraCryptCreateFileResult>(() async {
      try {
        cancellation.throwIfCancelled();
        return await ToolboxVeraCryptService().createContainerFile(
          request: snapshot,
          cancellationToken: cancellation,
          onProgress: (progress) {
            try {
              onProgress?.call(progress);
            } on Object {
              cancellation.cancel();
            }
          },
        );
      } finally {
        snapshot.keyFile?.disposeSensitive();
        snapshot.hiddenVolume?.keyFile?.disposeSensitive();
        outer.dispose();
        hidden?.dispose();
      }
    });
    return VeraCryptCreateWorkerOperation._(
      result: result,
      cancel: cancellation.cancel,
    );
  }
}
