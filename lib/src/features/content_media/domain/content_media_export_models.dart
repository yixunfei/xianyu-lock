import 'dart:async';
import 'dart:typed_data';

final class ContentMediaExportResultForTesting {
  const ContentMediaExportResultForTesting({
    required this.savedPath,
    required this.committed,
    required this.cancelledByUser,
    this.indeterminate = false,
  });

  const ContentMediaExportResultForTesting.cancelled()
    : savedPath = null,
      committed = false,
      cancelledByUser = true,
      indeterminate = false;

  final String? savedPath;
  final bool committed;
  final bool cancelledByUser;
  final bool indeterminate;
}

final class ContentMediaCopyHooksForTesting {
  const ContentMediaCopyHooksForTesting({this.onCopyCreated, this.onCopyWiped});

  final void Function(Uint8List)? onCopyCreated;
  final void Function(Uint8List)? onCopyWiped;
}

final class ContentMediaNativeExportHooksForTesting {
  const ContentMediaNativeExportHooksForTesting({
    this.beforePendingOpen,
    this.onPendingOpened,
    this.afterChunkWritten,
    this.beforeCommit,
    this.afterCommit,
  });

  final FutureOr<void> Function(String pendingPath)? beforePendingOpen;
  final void Function(String pendingPath)? onPendingOpened;
  final FutureOr<void> Function()? afterChunkWritten;
  final FutureOr<void> Function()? beforeCommit;
  final FutureOr<void> Function()? afterCommit;
}
