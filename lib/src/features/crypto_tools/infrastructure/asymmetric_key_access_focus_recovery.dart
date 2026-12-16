import '../../../services/toolbox_window_focus_recovery.dart';

const String toolboxAsymmetricKeyAccessFocusChannelName =
    toolboxWindowFocusChannelName;
const String toolboxAsymmetricKeyAccessFocusMethodName =
    toolboxWindowFocusRestoreMethodName;

typedef ToolboxAsymmetricKeyAccessFocusRecovery = ToolboxWindowFocusRecovery;

ToolboxAsymmetricKeyAccessFocusRecovery
createToolboxAsymmetricKeyAccessFocusRecovery() {
  return MethodChannelToolboxAsymmetricKeyAccessFocusRecovery();
}

typedef MethodChannelToolboxAsymmetricKeyAccessFocusRecovery =
    MethodChannelToolboxWindowFocusRecovery;
