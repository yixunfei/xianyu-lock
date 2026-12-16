import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_diagnostics.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('emits ordered correlated management events', () {
    final sink = _RecordingSink();
    final diagnostics = ToolboxVeraCryptManagementDiagnostics(
      sink: sink,
      enabled: true,
    );

    final trace = diagnostics.start(
      'import-files',
      data: const <String, Object?>{'sourceCount': 2},
    );
    trace.event(
      phase: 'source_hash',
      status: 'progress',
      data: const <String, Object?>{'sourceIndex': 0, 'percent': 50},
    );
    trace.completed(
      data: const <String, Object?>{'committed': 2, 'skipped': 0},
    );

    expect(sink.events, hasLength(3));
    expect(
      sink.events.map((event) => event.data['sequence']),
      orderedEquals(<int>[1, 2, 3]),
    );
    expect(
      sink.events.map((event) => event.data['operationId']).toSet(),
      <String>{'vc-000001'},
    );
    expect(sink.events.last.level, ToolboxVeraCryptDiagnosticLevel.info);
    expect(sink.events.last.data['committed'], 2);
  });

  test('redacts paths and full digests from all string data', () {
    final sink = _RecordingSink();
    final diagnostics = ToolboxVeraCryptManagementDiagnostics(
      sink: sink,
      enabled: true,
    );
    final trace = diagnostics.start('replace-file');

    trace.event(
      phase: 'sanitization_probe',
      status: 'completed',
      data: const <String, Object?>{
        'windows': r'C:\Users\alice\private\container.hc',
        'unix': '/home/alice/private/container.hc',
        'digest':
            '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      },
    );

    final serialized = sink.events.last.data.toString();
    expect(serialized, isNot(contains('alice')));
    expect(serialized, isNot(contains('container.hc')));
    expect(serialized, isNot(contains('0123456789abcdef')));
    expect(serialized, contains('[redacted-path]'));
    expect(serialized, contains('[redacted-digest]'));
  });

  test('reports filesystem failures without path or raw message', () {
    final sink = _RecordingSink();
    final diagnostics = ToolboxVeraCryptManagementDiagnostics(
      sink: sink,
      enabled: true,
    );
    final trace = diagnostics.start('import-folder');

    trace.failed(
      'source_bind',
      const FileSystemException(
        'could not open secret-source-name.txt',
        r'C:\vault\secret-source-name.txt',
      ),
    );

    final failure = sink.events.last;
    expect(failure.level, ToolboxVeraCryptDiagnosticLevel.error);
    expect(failure.data['errorType'], 'FileSystemException');
    expect(failure.data['errorCode'], 'file_system_failure');
    expect(failure.data.toString(), isNot(contains('secret-source-name')));
    expect(failure.data.toString(), isNot(contains(r'C:\vault')));
  });

  test(
    'disabled diagnostics do not emit or evaluate unsafe values',
    _disabledDiagnosticsDoNotEmit,
  );
}

void _disabledDiagnosticsDoNotEmit() {
  final sink = _RecordingSink();
  final diagnostics = ToolboxVeraCryptManagementDiagnostics(
    sink: sink,
    enabled: false,
  );

  final trace = diagnostics.start('delete-entry');
  trace.event(
    phase: 'mutation',
    status: 'completed',
    data: <String, Object?>{'unsafe': _UnsafeValue()},
  );
  trace.completed();

  expect(sink.events, isEmpty);
}

final class _RecordingSink implements ToolboxVeraCryptDiagnosticSink {
  final List<_RecordedEvent> events = <_RecordedEvent>[];

  @override
  void write({
    required ToolboxVeraCryptDiagnosticLevel level,
    required String message,
    required Map<String, Object?> data,
  }) {
    events.add(_RecordedEvent(level: level, message: message, data: data));
  }
}

final class _RecordedEvent {
  const _RecordedEvent({
    required this.level,
    required this.message,
    required this.data,
  });

  final ToolboxVeraCryptDiagnosticLevel level;
  final String message;
  final Map<String, Object?> data;
}

final class _UnsafeValue {
  @override
  String toString() => throw StateError('must not be evaluated');
}
