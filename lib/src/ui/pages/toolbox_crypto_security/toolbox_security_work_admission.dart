import 'package:flutter/foundation.dart';

import '../../../services/toolbox_security_work_admission_controller.dart';

final ToolboxSecurityWorkAdmissionController
toolboxSecurityWorkAdmissionController =
    _createToolboxSecurityWorkAdmissionController();

ToolboxSecurityWorkAdmissionController
_createToolboxSecurityWorkAdmissionController() {
  const mib = 1024 * 1024;
  if (kIsWeb) {
    return ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 320 * mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
  }
  return switch (defaultTargetPlatform) {
    TargetPlatform.android ||
    TargetPlatform.iOS => ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 384 * mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    ),
    _ => ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 768 * mib,
      memoryHardLaneCount: 2,
      totalCpuSlots: 2,
    ),
  };
}
