import 'dart:async';

enum AttachmentCleanupNotice { unconfirmed, retried }

/// A failed or cancelled picker can still own a partial private copy. Both
/// replies may mention the same request, but only one retry batch may run.
final class AttachmentPickerCleanup {
  AttachmentPickerCleanup(this._invoke, this._onCleanup);

  final Future<Map<Object?, Object?>> Function(String method) _invoke;
  final void Function(AttachmentCleanupNotice)? _onCleanup;
  Future<void>? _retry;

  // The platform adapter validates the reply's operation ID before this call.
  void observe(Map<Object?, Object?> reply) {
    if (reply['status'] != 'selected' && reply['cleanupPending'] == true) {
      _retry ??= _retryRelease();
    }
  }

  Future<void> _retryRelease() async {
    final confirmed = await AttachmentSourceCleanup().release(
      () => _invoke('release'),
    );
    _onCleanup?.call(
      confirmed
          ? AttachmentCleanupNotice.retried
          : AttachmentCleanupNotice.unconfirmed,
    );
  }

  Future<void> cancel() async {
    if (_retry == null) {
      try {
        observe(
          await _invoke('cancel').timeout(const Duration(milliseconds: 500)),
        );
      } on Object {
        // Preserve the original cancellation or picker failure. A late pick
        // reply can still report its pending cleanup through observe().
      }
    }
    await _retry;
  }
}

/// One reader owns the temporary copy. Retries never repeat preparation or send.
final class AttachmentSourceLease {
  AttachmentSourceLease(this._path, {this._release});

  String? _path;
  final Future<bool> Function()? _release;
  Future<bool>? _released;

  Future<void> read(Future<void> Function(String) prepare) async {
    final path = _path;
    if (path == null) throw StateError('Attachment source already consumed.');
    _path = null;
    try {
      await prepare(path);
    } finally {
      await close();
    }
  }

  Future<bool> close() {
    _path = null;
    return _released ??= _finish();
  }

  Future<bool> _finish() async {
    final release = _release;
    // An ordinary desktop selection is the user's original, never ours to delete.
    if (release == null || await release()) return true;
    // One bounded follow-up batch per owner. The native cache sweep remains
    // responsible if the platform is still unavailable after both batches.
    await Future<void>.delayed(const Duration(milliseconds: 250));
    return release();
  }
}

/// Revokes application access immediately, independently of native deletion.
/// Only a matching, confirmed release can make later calls skip the channel.
final class AttachmentSourceCleanup {
  Future<bool>? _cleanup;
  bool get revoked => _cleanup != null || _retryRequired;
  bool _retryRequired = false;

  Future<bool> release(Future<Map<Object?, Object?>> Function() send) =>
      _cleanup ??= _releaseNative(send);

  Future<bool> _releaseNative(
    Future<Map<Object?, Object?>> Function() send,
  ) async {
    for (var attempt = 0; attempt < 3; attempt++) {
      if (attempt > 0) {
        await Future<void>.delayed(Duration(milliseconds: 50 * attempt));
      }
      try {
        final reply = await send().timeout(const Duration(milliseconds: 500));
        if (reply['status'] == 'released') return true;
      } on Object {
        // Keep access revoked while retrying physical deletion.
      }
    }
    _retryRequired = true;
    _cleanup = null;
    return false;
  }
}
