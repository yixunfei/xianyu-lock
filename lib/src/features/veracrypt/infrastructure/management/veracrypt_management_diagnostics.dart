import 'dart:io';

import 'package:flutter/foundation.dart';

import '../../../../services/app_log_service.dart';
import '../fat32/veracrypt_fat32_errors.dart';
import 'veracrypt_management_models.dart';

enum ToolboxVeraCryptDiagnosticLevel { debug, info, warning, error }

abstract interface class ToolboxVeraCryptDiagnosticSink {
  void write({
    required ToolboxVeraCryptDiagnosticLevel level,
    required String message,
    required Map<String, Object?> data,
  });
}

final class ToolboxVeraCryptNoopDiagnosticSink
    implements ToolboxVeraCryptDiagnosticSink {
  const ToolboxVeraCryptNoopDiagnosticSink();

  @override
  void write({
    required ToolboxVeraCryptDiagnosticLevel level,
    required String message,
    required Map<String, Object?> data,
  }) {}
}

final class ToolboxVeraCryptAppLogSink
    implements ToolboxVeraCryptDiagnosticSink {
  const ToolboxVeraCryptAppLogSink(this._log);

  final AppLogService _log;

  @override
  void write({
    required ToolboxVeraCryptDiagnosticLevel level,
    required String message,
    required Map<String, Object?> data,
  }) {
    switch (level) {
      case ToolboxVeraCryptDiagnosticLevel.debug:
        _log.d(_tag, message, data: data);
      case ToolboxVeraCryptDiagnosticLevel.info:
        _log.i(_tag, message, data: data);
      case ToolboxVeraCryptDiagnosticLevel.warning:
        _log.w(_tag, message, data: data);
      case ToolboxVeraCryptDiagnosticLevel.error:
        _log.e(_tag, message, data: data);
    }
  }

  static const String _tag = 'VeraCryptManagement';
}

final class ToolboxVeraCryptManagementDiagnostics {
  factory ToolboxVeraCryptManagementDiagnostics({
    required ToolboxVeraCryptDiagnosticSink sink,
    required bool enabled,
  }) => ToolboxVeraCryptManagementDiagnostics._(sink: sink, enabled: enabled);

  ToolboxVeraCryptManagementDiagnostics._({
    required this._sink,
    required this._enabled,
  });

  factory ToolboxVeraCryptManagementDiagnostics.app() =>
      ToolboxVeraCryptManagementDiagnostics(
        sink: ToolboxVeraCryptAppLogSink(AppLogService.instance),
        enabled: diagnosticLoggingEnabled,
      );

  factory ToolboxVeraCryptManagementDiagnostics.disabled() =>
      ToolboxVeraCryptManagementDiagnostics(
        sink: const ToolboxVeraCryptNoopDiagnosticSink(),
        enabled: false,
      );

  static const bool diagnosticLoggingEnabled =
      kDebugMode &&
      bool.fromEnvironment('CVT_ENABLE_DIAGNOSTIC_LOGS', defaultValue: false) &&
      bool.fromEnvironment(
        'CVT_ENABLE_VERACRYPT_MANAGEMENT_LOGS',
        defaultValue: false,
      );

  final ToolboxVeraCryptDiagnosticSink _sink;
  final bool _enabled;
  int _nextOperationSequence = 0;

  bool get enabled => _enabled;

  ToolboxVeraCryptManagementTrace start(
    String action, {
    Map<String, Object?> data = const <String, Object?>{},
  }) {
    _nextOperationSequence += 1;
    final trace = ToolboxVeraCryptManagementTrace._(
      diagnostics: this,
      operationId: 'vc-${_nextOperationSequence.toString().padLeft(6, '0')}',
      action: action,
    );
    trace.event(phase: 'operation', status: 'started', data: data);
    return trace;
  }

  void _write({
    required ToolboxVeraCryptDiagnosticLevel level,
    required String message,
    required Map<String, Object?> data,
  }) {
    if (!_enabled) return;
    _sink.write(level: level, message: message, data: _sanitizeData(data));
  }
}

final class ToolboxVeraCryptManagementTrace {
  ToolboxVeraCryptManagementTrace._({
    required this._diagnostics,
    required this.operationId,
    required this.action,
  }) : _stopwatch = Stopwatch()..start();

  final ToolboxVeraCryptManagementDiagnostics _diagnostics;
  final String operationId;
  final String action;
  final Stopwatch _stopwatch;
  int _sequence = 0;
  bool _finished = false;

  bool get enabled => _diagnostics.enabled;

  void event({
    required String phase,
    required String status,
    ToolboxVeraCryptDiagnosticLevel level =
        ToolboxVeraCryptDiagnosticLevel.debug,
    Map<String, Object?> data = const <String, Object?>{},
  }) {
    if (!enabled) return;
    _sequence += 1;
    _diagnostics._write(
      level: level,
      message: '$phase.$status',
      data: <String, Object?>{
        'operationId': operationId,
        'action': action,
        'sequence': _sequence,
        'phase': phase,
        'status': status,
        'elapsedMs': _stopwatch.elapsedMilliseconds,
        ...data,
      },
    );
  }

  void completed({Map<String, Object?> data = const <String, Object?>{}}) {
    if (_finished) return;
    _finished = true;
    event(
      phase: 'operation',
      status: 'completed',
      level: ToolboxVeraCryptDiagnosticLevel.info,
      data: data,
    );
  }

  void cancelled(
    String phase, {
    String reason = 'user_or_lifecycle_cancelled',
  }) {
    if (_finished) return;
    _finished = true;
    event(
      phase: phase,
      status: 'cancelled',
      level: ToolboxVeraCryptDiagnosticLevel.warning,
      data: <String, Object?>{'reason': reason},
    );
  }

  void failed(String phase, Object error) {
    if (_finished) return;
    _finished = true;
    event(
      phase: phase,
      status: 'failed',
      level: ToolboxVeraCryptDiagnosticLevel.error,
      data: _safeErrorData(error),
    );
  }

  void error(String phase, Object error) {
    event(
      phase: phase,
      status: 'failed',
      level: ToolboxVeraCryptDiagnosticLevel.error,
      data: _safeErrorData(error),
    );
  }
}

Map<String, Object?> _sanitizeData(Map<String, Object?> data) {
  return <String, Object?>{
    for (final entry in data.entries) entry.key: _sanitizeValue(entry.value),
  };
}

Object? _sanitizeValue(Object? value) {
  if (value == null || value is bool || value is num) return value;
  if (value is Enum) return value.name;
  if (value is String) return _sanitizeString(value);
  if (value is Iterable<Object?>) {
    return value.take(32).map<Object?>(_sanitizeValue).toList(growable: false);
  }
  if (value is Map<Object?, Object?>) {
    return <String, Object?>{
      for (final entry in value.entries.take(32))
        _sanitizeString('${entry.key}'): _sanitizeValue(entry.value),
    };
  }
  return value.runtimeType.toString();
}

String _sanitizeString(String value) {
  var sanitized = value
      .replaceAll(RegExp(r'[A-Za-z]:[\\/][^\s,;]+'), '[redacted-path]')
      .replaceAll(RegExp(r'\b[0-9a-fA-F]{64}\b'), '[redacted-digest]');
  sanitized = sanitized.replaceAllMapped(
    RegExp(r'(^|[\s(=])/[^\s,;]+'),
    (match) => '${match.group(1)}[redacted-path]',
  );
  if (sanitized.length > 256) {
    sanitized = '${sanitized.substring(0, 256)}…';
  }
  return sanitized;
}

Map<String, Object?> _safeErrorData(Object error) {
  final data = <String, Object?>{'errorType': error.runtimeType.toString()};
  if (error is ToolboxVeraCryptFat32Exception) {
    data['errorCode'] = error.code.name;
  } else if (error is ToolboxVeraCryptManagementOpenException) {
    data['openStatus'] = error.status.name;
  } else if (error is ToolboxVeraCryptPendingMutationException) {
    data['pendingCount'] = error.operationCount;
  } else if (error is FormatException) {
    data['errorCode'] = 'invalid_format';
  } else if (error is FileSystemException) {
    data['errorCode'] = 'file_system_failure';
  } else if (error is StateError) {
    data['errorCode'] = 'invalid_state';
  }
  return data;
}
