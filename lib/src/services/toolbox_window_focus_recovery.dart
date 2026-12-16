import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

const String toolboxWindowFocusChannelName =
    'app.vocabulary.cipher_vault_toolbox/window_focus';
const String toolboxWindowFocusRestoreMethodName =
    'restoreAndConfirmForeground';

/// Confirms that the application and its Flutter view own foreground focus.
///
/// The native implementation must not steal focus from another application.
/// A successful result is therefore strong enough to repair a missing Flutter
/// focus notification without weakening the prompt coordinator's boundary.
abstract interface class ToolboxWindowFocusRecovery {
  Future<bool> restoreAndConfirmForeground();
}

ToolboxWindowFocusRecovery createToolboxWindowFocusRecovery() =>
    MethodChannelToolboxWindowFocusRecovery();

final class MethodChannelToolboxWindowFocusRecovery
    implements ToolboxWindowFocusRecovery {
  MethodChannelToolboxWindowFocusRecovery({
    MethodChannel? channelForTesting,
    this.windowsPlatformForTesting,
  }) : _channel =
           channelForTesting ??
           const MethodChannel(toolboxWindowFocusChannelName);

  final MethodChannel _channel;
  final bool? windowsPlatformForTesting;

  @override
  Future<bool> restoreAndConfirmForeground() async {
    final windowsPlatform =
        windowsPlatformForTesting ??
        (!kIsWeb && defaultTargetPlatform == TargetPlatform.windows);
    if (!windowsPlatform) {
      return false;
    }
    try {
      return await _channel.invokeMethod<bool>(
            toolboxWindowFocusRestoreMethodName,
          ) ??
          false;
    } on Object {
      // Focus recovery is optional and always fails closed.
      return false;
    }
  }
}
