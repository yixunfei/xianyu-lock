import 'package:flutter_test/flutter_test.dart';

import 'package:cipher_vault_toolbox/src/services/toolbox_device_memory.dart';

void main() {
  test('computes a bounded safe threshold from available memory', () async {
    const snapshot = ToolboxDeviceMemorySnapshot(
      availableBytes: 1024 * 1024 * 1024,
      totalBytes: 2 * 1024 * 1024 * 1024,
      source: 'test',
    );
    final hint = await ToolboxDeviceMemory.assess(
      estimatedPeakBytes: 300 * 1024 * 1024,
      snapshot: snapshot,
    );

    expect(hint.safeBytes, (1024 * 1024 * 1024 * 35) ~/ 100);
    expect(hint.isWarning, isTrue);
    expect(hint.exceedsSafeBudget, isFalse);
  });

  test('unknown platform memory never becomes a hard rejection', () async {
    const snapshot = ToolboxDeviceMemorySnapshot(
      availableBytes: null,
      source: 'test-unknown',
    );
    final hint = await ToolboxDeviceMemory.assess(
      estimatedPeakBytes: 8 * 1024 * 1024 * 1024,
      snapshot: snapshot,
    );

    expect(hint.isKnown, isFalse);
    expect(hint.exceedsSafeBudget, isFalse);
  });

  test('non-positive available memory is treated as unknown', () async {
    const snapshot = ToolboxDeviceMemorySnapshot(
      availableBytes: 0,
      totalBytes: 2 * 1024 * 1024 * 1024,
      source: 'test-invalid',
    );
    final hint = await ToolboxDeviceMemory.assess(
      estimatedPeakBytes: 64 * 1024 * 1024,
      snapshot: snapshot,
    );

    expect(hint.safeBytes, isNull);
    expect(hint.isKnown, isFalse);
    expect(hint.exceedsSafeBudget, isFalse);
  });

  test('safe threshold never exceeds currently available memory', () async {
    const snapshot = ToolboxDeviceMemorySnapshot(
      availableBytes: 32 * 1024 * 1024,
      totalBytes: 2 * 1024 * 1024 * 1024,
      source: 'test-low-memory',
    );
    final hint = await ToolboxDeviceMemory.assess(
      estimatedPeakBytes: 40 * 1024 * 1024,
      snapshot: snapshot,
    );

    expect(hint.safeBytes, snapshot.availableBytes);
    expect(hint.isWarning, isTrue);
    expect(hint.exceedsSafeBudget, isTrue);
  });

  test('formats large byte values for user-facing hints', () {
    expect(ToolboxDeviceMemory.formatBytes(1024), '1.0 KiB');
    expect(ToolboxDeviceMemory.formatBytes(512 * 1024 * 1024), '512 MiB');
  });
}
