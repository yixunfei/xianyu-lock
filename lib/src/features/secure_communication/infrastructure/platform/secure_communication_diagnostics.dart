import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as path;

enum CommunicationDiagnosticEvent {
  lifecycle,
  viewFocus,
  probeStarted,
  probeCompleted,
  probeFailed,
  operationFailed,
  operationStarted,
  operationCompleted,
  artifactReceived,
  toolReturned,
  invitationSealStarted,
  invitationSealed,
  invitationDisplayReturned,
  invitationFileReturned,
}

/// Opt-in, bounded diagnostics. The schema cannot accept message text, keys,
/// invitation bytes, identity identifiers, or arbitrary exception strings.
abstract final class SecureCommunicationDiagnostics {
  static const _directory = String.fromEnvironment(
    'CVT_COMMUNICATION_DIAGNOSTICS_DIR',
  );
  static var _remaining = 256;
  static Future<void> _pending = Future<void>.value();
  static bool get enabled => path.isAbsolute(_directory);
  static String get _filePath =>
      path.join(_directory, 'communication-$pid.jsonl');

  static void record(
    CommunicationDiagnosticEvent event, {
    int? code,
    int? bits,
    bool? active,
    bool? controlled,
    int? elapsedMs,
  }) {
    if (_remaining <= 0 || !path.isAbsolute(_directory)) return;
    _remaining--;
    final entry = jsonEncode({
      'time': DateTime.now().toUtc().toIso8601String(),
      'event': event.name,
      'code': ?code,
      'bits': ?bits,
      'active': ?active,
      'controlled': ?controlled,
      'elapsedMs': ?elapsedMs,
    });
    _pending = _pending.then((_) async {
      try {
        final directory = await Directory(_directory).create(recursive: true);
        final file = File(
          path.join(directory.path, 'communication-$pid.jsonl'),
        );
        if (await file.exists() && await file.length() >= 128 * 1024) return;
        await file.writeAsString(
          '$entry\n',
          mode: FileMode.append,
          flush: true,
        );
      } on Object {
        // Diagnostic storage cannot change communication admission or results.
      }
    });
  }

  static Future<Uint8List> exportSanitized() async {
    if (!enabled) throw StateError('Communication diagnostics disabled.');
    await _pending.timeout(const Duration(seconds: 5));
    final file = File(_filePath);
    if (await file.length().timeout(const Duration(seconds: 5)) > 128 * 1024) {
      throw const FormatException('Diagnostic file exceeds limit.');
    }
    final bytes = await file.readAsBytes().timeout(const Duration(seconds: 5));
    return sanitize(bytes);
  }

  /// Rebuilds the public bundle from a strict scalar allowlist even if an on-disk
  /// diagnostic file was edited. Paths and arbitrary strings cannot be exported.
  static Uint8List sanitize(Uint8List bytes) {
    if (bytes.length > 128 * 1024) {
      throw const FormatException('Diagnostic limit.');
    }
    final events = CommunicationDiagnosticEvent.values
        .map((e) => e.name)
        .toSet();
    final records = <Map<String, Object?>>[];
    for (final line in const LineSplitter().convert(utf8.decode(bytes))) {
      if (records.length == 256) break;
      try {
        final value = jsonDecode(line);
        if (value is! Map<String, dynamic> ||
            !events.contains(value['event'])) {
          continue;
        }
        final time = value['time'] is String
            ? DateTime.tryParse(value['time'] as String)
            : null;
        if (time == null) continue;
        records.add({
          'time': time.toUtc().toIso8601String(),
          'event': value['event'],
          for (final name in ['code', 'bits', 'elapsedMs'])
            if (value[name] is int &&
                (value[name] as int) >= 0 &&
                (value[name] as int) <= 0x7fffffff)
              name: value[name],
          for (final name in ['active', 'controlled'])
            if (value[name] is bool) name: value[name],
        });
      } on FormatException {
        continue;
      }
    }
    return Uint8List.fromList(
      utf8.encode(jsonEncode({'version': 1, 'events': records})),
    );
  }
}
