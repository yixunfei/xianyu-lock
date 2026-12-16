import 'dart:async';
import 'dart:typed_data';

import '../../../services/toolbox_security_work_admission_controller.dart';

typedef SteganographyPreparedStageRunner = Future<T> Function<T>({
  required ToolboxSecurityWorkSpec spec,
  required int operationEpoch,
  required ToolboxSecurityWorkCancellationToken cancellation,
  required Future<T> Function() body,
  FutureOr<void> Function(T result)? disposeCancelledResult,
});

typedef SteganographyOwnedCopiesRunner = Future<T> Function<T>(
  List<Uint8List?> sources,
  Future<T> Function(List<Uint8List?> copies) operation,
);
