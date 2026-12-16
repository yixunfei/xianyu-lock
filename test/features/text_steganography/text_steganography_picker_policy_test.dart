import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'pending text-carrier picker preserves only controlled mobile states',
    () {
      final coordinator = ToolboxPickerInteractionCoordinator(
        allowHostSuspensionWhilePickerOwnsUi: true,
        scope: 'text-steganography-picker-test',
      );
      addTearDown(coordinator.dispose);

      final interaction = coordinator.begin(
        purpose: 'text-steganography-carrier-import',
      );
      expect(
        coordinator.preservesPendingPickerAcross(
          ToolboxPickerHostLifecycle.inactive,
        ),
        isTrue,
      );
      expect(
        coordinator.preservesPendingPickerAcross(
          ToolboxPickerHostLifecycle.hidden,
        ),
        isTrue,
      );
      expect(
        coordinator.preservesPendingPickerAcross(
          ToolboxPickerHostLifecycle.paused,
        ),
        isTrue,
      );
      expect(
        coordinator.preservesPendingPickerAcross(
          ToolboxPickerHostLifecycle.detached,
        ),
        isFalse,
      );

      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.detached);
      expect(interaction.isCancelled, isTrue);
      expect(
        interaction.cancellationReason,
        ToolboxPickerCancellationReason.hardLifecycleBoundary,
      );
    },
  );
}
