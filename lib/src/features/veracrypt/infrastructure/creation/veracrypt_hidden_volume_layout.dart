import '../service/veracrypt_creation_contracts.dart';
import '../service/veracrypt_policy.dart';
import 'veracrypt_volume_layout.dart';

final class VeraCryptHiddenVolumePlan {
  const VeraCryptHiddenVolumePlan({
    required this.requestedSize,
    required this.reservedEndArea,
    required this.encryptedAreaStart,
    required this.volumePlan,
  });

  final int requestedSize;
  final int reservedEndArea;
  final int encryptedAreaStart;
  final VeraCryptCreateVolumePlan volumePlan;

  int get encryptedAreaLength => volumePlan.encryptedAreaLength;
  int get encryptedAreaEnd => encryptedAreaStart + encryptedAreaLength;
}

final class VeraCryptHiddenVolumeLayoutPlanner {
  const VeraCryptHiddenVolumeLayoutPlanner({
    this.volumePlanner = const VeraCryptVolumeLayoutPlanner(),
  });

  final VeraCryptVolumeLayoutPlanner volumePlanner;

  VeraCryptHiddenVolumePlan plan({
    required VeraCryptCreateVolumePlan outerPlan,
    required ToolboxVeraCryptHiddenVolumeCreateRequest request,
  }) {
    final hiddenSize = request.size;
    if (hiddenSize < 1024 * 1024 ||
        hiddenSize % veracryptCreateSectorBytes != 0) {
      throw ArgumentError.value(
        hiddenSize,
        'hiddenVolume.size',
        'must be at least 1 MiB and aligned to 512 bytes',
      );
    }
    if (hiddenSize > outerPlan.encryptedAreaLength) {
      throw ArgumentError.value(
        hiddenSize,
        'hiddenVolume.size',
        'does not fit inside the outer encrypted area',
      );
    }
    final reservedEndArea = veracryptHiddenVolumeReservedEndArea(hiddenSize);
    final encryptedAreaLength = hiddenSize - reservedEndArea;
    final encryptedAreaStart =
        outerPlan.containerSize - veracryptBackupHeaderAreaSize - hiddenSize;
    final outerDataEnd =
        veracryptDataAreaOffset + outerPlan.encryptedAreaLength;
    if (encryptedAreaStart < veracryptDataAreaOffset ||
        encryptedAreaStart + encryptedAreaLength > outerDataEnd) {
      throw ArgumentError.value(
        hiddenSize,
        'hiddenVolume.size',
        'produces an invalid VeraCrypt hidden-volume range',
      );
    }
    final outerAllocatedEnd =
        veracryptDataAreaOffset + outerPlan.allocatedDataEnd;
    if (outerAllocatedEnd > encryptedAreaStart) {
      throw ArgumentError.value(
        hiddenSize,
        'hiddenVolume.size',
        'overlaps outer-volume filesystem content',
      );
    }
    final hiddenPlan = volumePlanner.planDataArea(
      containerSize: hiddenSize,
      encryptedAreaLength: encryptedAreaLength,
      files: request.files,
    );
    return VeraCryptHiddenVolumePlan(
      requestedSize: hiddenSize,
      reservedEndArea: reservedEndArea,
      encryptedAreaStart: encryptedAreaStart,
      volumePlan: hiddenPlan,
    );
  }
}
