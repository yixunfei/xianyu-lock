import 'package:flutter/foundation.dart';

/// The write authority carried by the selected VeraCrypt container.
///
/// A provider-returned path is not itself proof of durable write authority on
/// Android or iOS. Those platforms remain read-only until the application owns
/// an explicit SAF persistable grant or security-scoped capability.
enum VeraCryptContainerWriteCapability {
  none,
  readOnlyProviderPath,
  nativeStableHandleLease;

  bool get allowsInPlaceWrite =>
      this == VeraCryptContainerWriteCapability.nativeStableHandleLease;
}

VeraCryptContainerWriteCapability resolveVeraCryptContainerWriteCapability({
  required bool isWeb,
  required TargetPlatform platform,
  bool nativeStableHandleAvailable = false,
}) {
  if (isWeb) {
    return VeraCryptContainerWriteCapability.readOnlyProviderPath;
  }
  return switch (platform) {
    // A path is not a durable write capability on any platform: it can be
    // replaced between identity checks, target-volume reopen, and FAT
    // mutation. In-place writes remain disabled until the picker returns an
    // app-owned native access lease that keeps one stable OS handle for the
    // complete transaction. Read-only unlock/browse/export remains available.
    TargetPlatform.windows =>
      nativeStableHandleAvailable
          ? VeraCryptContainerWriteCapability.nativeStableHandleLease
          : VeraCryptContainerWriteCapability.readOnlyProviderPath,
    TargetPlatform.linux ||
    TargetPlatform.macOS ||
    TargetPlatform.android ||
    TargetPlatform.iOS =>
      VeraCryptContainerWriteCapability.readOnlyProviderPath,
    TargetPlatform.fuchsia => VeraCryptContainerWriteCapability.none,
  };
}
