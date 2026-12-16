import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_container_access.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('mobile provider paths are read-only without durable capabilities', () {
    for (final platform in <TargetPlatform>[
      TargetPlatform.android,
      TargetPlatform.iOS,
    ]) {
      final capability = resolveVeraCryptContainerWriteCapability(
        isWeb: false,
        platform: platform,
      );

      expect(
        capability,
        VeraCryptContainerWriteCapability.readOnlyProviderPath,
      );
      expect(capability.allowsInPlaceWrite, isFalse);
    }
  });

  test('desktop paths remain read-only without a stable native lease', () {
    for (final platform in <TargetPlatform>[
      TargetPlatform.windows,
      TargetPlatform.linux,
      TargetPlatform.macOS,
    ]) {
      final capability = resolveVeraCryptContainerWriteCapability(
        isWeb: false,
        platform: platform,
      );

      expect(
        capability,
        VeraCryptContainerWriteCapability.readOnlyProviderPath,
      );
      expect(capability.allowsInPlaceWrite, isFalse);
    }
  });

  test('Windows enables writes only with a negotiated stable native lease', () {
    expect(
      resolveVeraCryptContainerWriteCapability(
        isWeb: false,
        platform: TargetPlatform.windows,
        nativeStableHandleAvailable: true,
      ),
      VeraCryptContainerWriteCapability.nativeStableHandleLease,
    );
    expect(
      resolveVeraCryptContainerWriteCapability(
        isWeb: false,
        platform: TargetPlatform.linux,
        nativeStableHandleAvailable: true,
      ),
      VeraCryptContainerWriteCapability.readOnlyProviderPath,
    );
  });

  test('web and unknown platform policy fail closed', () {
    expect(
      resolveVeraCryptContainerWriteCapability(
        isWeb: true,
        platform: TargetPlatform.windows,
      ),
      VeraCryptContainerWriteCapability.readOnlyProviderPath,
    );
    expect(
      resolveVeraCryptContainerWriteCapability(
        isWeb: false,
        platform: TargetPlatform.fuchsia,
      ),
      VeraCryptContainerWriteCapability.none,
    );
    expect(VeraCryptContainerWriteCapability.none.allowsInPlaceWrite, isFalse);
  });
}
