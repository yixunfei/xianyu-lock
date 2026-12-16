import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

/// Best-effort device memory information used for user-facing admission hints.
///
/// This is deliberately not a hard security boundary: operating systems may
/// reclaim memory between the probe and the operation. The actual operation
/// admission controller remains the final guard.
final class ToolboxDeviceMemorySnapshot {
  const ToolboxDeviceMemorySnapshot({
    required this.availableBytes,
    this.totalBytes,
    required this.source,
  });

  final int? availableBytes;
  final int? totalBytes;
  final String source;

  bool get isKnown => availableBytes != null && availableBytes! > 0;
}

final class ToolboxDeviceMemoryHint {
  const ToolboxDeviceMemoryHint({
    required this.requiredBytes,
    required this.safeBytes,
    required this.snapshot,
  });

  final int requiredBytes;
  final int? safeBytes;
  final ToolboxDeviceMemorySnapshot snapshot;

  bool get isKnown => snapshot.isKnown && safeBytes != null;
  bool get exceedsSafeBudget => isKnown && requiredBytes > safeBytes!;

  /// The warning threshold is intentionally below the hard admission limit so
  /// users get a chance to cancel before a large decode starts.
  bool get isWarning => isKnown && requiredBytes > (safeBytes! * 0.7).floor();
}

final class ToolboxDeviceMemory {
  ToolboxDeviceMemory._();

  static const MethodChannel _channel = MethodChannel(
    'app.vocabulary.cipher_vault_toolbox/device_memory',
  );
  static const int minimumSafeBytes = 64 * 1024 * 1024;
  static const int maximumSafeBytes = 2 * 1024 * 1024 * 1024;
  static const double safeFraction = 0.35;

  static Future<ToolboxDeviceMemorySnapshot> probe({
    Duration timeout = const Duration(milliseconds: 600),
  }) async {
    if (kIsWeb) {
      return const ToolboxDeviceMemorySnapshot(
        availableBytes: null,
        source: 'web-unknown',
      );
    }
    if (Platform.isLinux) {
      final linux = await _probeLinux();
      if (linux != null) return linux;
    }
    if (Platform.isWindows) {
      final windows = _probeWindows();
      if (windows != null) return windows;
    }
    if (Platform.isAndroid || Platform.isIOS) {
      try {
        final result = await _channel
            .invokeMapMethod<String, Object?>('getAvailableMemory')
            .timeout(timeout);
        final available = _positiveInt(result?['availableBytes']);
        final total = _positiveInt(result?['totalBytes']);
        if (available != null) {
          return ToolboxDeviceMemorySnapshot(
            availableBytes: available,
            totalBytes: total,
            source: Platform.isAndroid ? 'android' : 'ios',
          );
        }
      } on Object {
        // Fall through to the unknown snapshot. Hints must never block media.
      }
    }
    return const ToolboxDeviceMemorySnapshot(
      availableBytes: null,
      source: 'unavailable',
    );
  }

  static Future<ToolboxDeviceMemoryHint> assess({
    required int estimatedPeakBytes,
    ToolboxDeviceMemorySnapshot? snapshot,
  }) async {
    if (estimatedPeakBytes <= 0) {
      throw ArgumentError.value(estimatedPeakBytes, 'estimatedPeakBytes');
    }
    final current = snapshot ?? await probe();
    final available = current.isKnown ? current.availableBytes! : null;
    final fractionBudget = available == null
        ? null
        : (available * safeFraction).floor().clamp(
            minimumSafeBytes,
            maximumSafeBytes,
          );
    final safe = fractionBudget?.clamp(1, available!);
    return ToolboxDeviceMemoryHint(
      requiredBytes: estimatedPeakBytes,
      safeBytes: safe,
      snapshot: current,
    );
  }

  static Future<ToolboxDeviceMemorySnapshot?> _probeLinux() async {
    try {
      final file = File('/proc/meminfo');
      if (!await file.exists()) return null;
      final lines = await file.readAsLines();
      int? available;
      int? total;
      for (final line in lines) {
        final parts = line.split(RegExp(r'\s+'));
        if (parts.length < 2) continue;
        final value = int.tryParse(parts[1]);
        if (value == null || value <= 0) continue;
        final bytes = value * 1024;
        if (line.startsWith('MemAvailable:')) available = bytes;
        if (line.startsWith('MemTotal:')) total = bytes;
      }
      if (available == null) return null;
      return ToolboxDeviceMemorySnapshot(
        availableBytes: available,
        totalBytes: total,
        source: 'linux-procfs',
      );
    } on Object {
      return null;
    }
  }

  static ToolboxDeviceMemorySnapshot? _probeWindows() {
    try {
      final library = DynamicLibrary.open('kernel32.dll');
      final status = library
          .lookupFunction<
            _GlobalMemoryStatusExNative,
            _GlobalMemoryStatusExDart
          >('GlobalMemoryStatusEx');
      final memory = calloc<_MemoryStatusEx>()
        ..ref.dwLength = sizeOf<_MemoryStatusEx>();
      try {
        if (status(memory) == 0) return null;
        final available = memory.ref.ullAvailPhys;
        final total = memory.ref.ullTotalPhys;
        if (available <= 0 || total <= 0) return null;
        return ToolboxDeviceMemorySnapshot(
          availableBytes: available,
          totalBytes: total,
          source: 'windows-kernel32',
        );
      } finally {
        calloc.free(memory);
      }
    } on Object {
      return null;
    }
  }

  static int? _positiveInt(Object? value) {
    if (value is int && value > 0) return value;
    if (value is num && value > 0) return value.toInt();
    if (value is String) {
      final parsed = int.tryParse(value.trim());
      return parsed != null && parsed > 0 ? parsed : null;
    }
    return null;
  }

  static String formatBytes(int bytes) {
    if (bytes < 1024) return '$bytes B';
    var value = bytes / 1024;
    const units = <String>['KiB', 'MiB', 'GiB', 'TiB'];
    var index = 0;
    while (value >= 1024 && index < units.length - 1) {
      value /= 1024;
      index += 1;
    }
    return '${value.toStringAsFixed(value >= 10 ? 0 : 1)} ${units[index]}';
  }

  @visibleForTesting
  static int parseLinuxMemInfoForTesting(String content) {
    final decoded = utf8.encode(content);
    var total = 0;
    for (final line in utf8.decode(decoded).split('\n')) {
      if (!line.startsWith('MemAvailable:')) continue;
      final parts = line.split(RegExp(r'\s+'));
      if (parts.length >= 2) total = int.tryParse(parts[1]) ?? 0;
    }
    return total * 1024;
  }
}

final class _MemoryStatusEx extends Struct {
  @Uint32()
  external int dwLength;
  @Uint32()
  external int dwMemoryLoad;
  @Uint64()
  external int ullTotalPhys;
  @Uint64()
  external int ullAvailPhys;
  @Uint64()
  external int ullTotalPageFile;
  @Uint64()
  external int ullAvailPageFile;
  @Uint64()
  external int ullTotalVirtual;
  @Uint64()
  external int ullAvailVirtual;
  @Uint64()
  external int ullAvailExtendedVirtual;
}

typedef _GlobalMemoryStatusExNative = Int32 Function(Pointer<_MemoryStatusEx>);
typedef _GlobalMemoryStatusExDart = int Function(Pointer<_MemoryStatusEx>);
