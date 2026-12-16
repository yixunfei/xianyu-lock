import 'dart:io';

import 'package:flutter/foundation.dart';

import '../../../services/secure_input/controlled_external_operation_domain.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_window_focus_recovery.dart';

bool cryptoPickerAllowsHostSuspension({
  required bool isAndroid,
  required bool isIOS,
  required bool isWeb,
}) {
  if (isWeb) {
    return false;
  }
  return isAndroid || isIOS;
}

ToolboxPickerInteractionCoordinator createCryptoPickerInteractionCoordinator({
  ToolboxPickerInteractionGate? gate,
  ToolboxExternalOperationDomain? operationDomain,
  ToolboxWindowFocusRecovery? focusRecovery,
  VoidCallback? onFocusRecovered,
}) {
  return ToolboxPickerInteractionCoordinator(
    gate: gate,
    operationDomain: operationDomain,
    focusRecovery: focusRecovery ?? createToolboxWindowFocusRecovery(),
    onFocusRecovered: onFocusRecovered,
    // Windows native activation already distinguishes owned modal windows
    // from a switch to an unrelated app.
    allowsNativeHostBlur: kIsWeb || !Platform.isWindows,
    allowHostSuspensionWhilePickerOwnsUi: cryptoPickerAllowsHostSuspension(
      isAndroid: Platform.isAndroid,
      isIOS: Platform.isIOS,
      isWeb: kIsWeb,
    ),
  );
}
