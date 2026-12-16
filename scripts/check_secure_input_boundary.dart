import 'dart:io';

final _forbidden = <(String, RegExp)>[
  ('Flutter TextField', RegExp(r'\bTextField\s*\(')),
  ('Flutter TextFormField', RegExp(r'\bTextFormField\s*\(')),
  ('Flutter EditableText', RegExp(r'\bEditableText\s*\(')),
  ('Flutter text controller', RegExp(r'\bTextEditingController\b')),
  ('Dart clipboard API', RegExp(r'\bClipboard\.(?:getData|setData)\s*\(')),
  ('Dart-owned byte allocation', RegExp(r'\bUint8List\s*\(')),
  ('native byte view', RegExp(r'\.asTypedList\s*\(')),
  ('string from code units', RegExp(r'\bString\.fromCharCodes\s*\(')),
  ('UTF-8 plaintext decode', RegExp(r'\butf8\.decode\s*\(')),
];

Future<void> main(List<String> arguments) async {
  if (arguments.isNotEmpty) {
    stderr.writeln('Usage: dart run scripts/check_secure_input_boundary.dart');
    exitCode = 64;
    return;
  }
  final roots = <Directory>[
    Directory('lib/src/services/secure_input'),
    Directory('lib/src/ui/shared/secure_input'),
  ];
  if (roots.any((root) => !root.existsSync())) {
    stderr.writeln('Secure input module is missing.');
    exitCode = 66;
    return;
  }
  final violations = <String>[];
  for (final root in roots) {
    await for (final entity in root.list(recursive: true, followLinks: false)) {
      if (entity is! File || !entity.path.endsWith('.dart')) {
        continue;
      }
      final lines = await entity.readAsLines();
      for (var index = 0; index < lines.length; index += 1) {
        for (final rule in _forbidden) {
          if (rule.$2.hasMatch(lines[index])) {
            violations.add(
              '${entity.path}:${index + 1}: ${rule.$1}: ${lines[index].trim()}',
            );
          }
        }
      }
    }
  }
  await _scanDartFile(
    File('lib/src/services/toolbox_secure_secret.dart'),
    violations,
  );
  await _checkPlatformPasteBridges(violations);
  await _checkProductionKeyboardMapping(violations);
  if (violations.isNotEmpty) {
    stderr.writeln('Secure input boundary audit failed.');
    for (final violation in violations) {
      stderr.writeln(violation);
    }
    exitCode = 1;
    return;
  }
  stdout.writeln('Secure input boundary audit passed.');
}

Future<void> _checkProductionKeyboardMapping(List<String> violations) async {
  for (final path in <String>[
    'lib/src/services/secure_input/secure_keyboard_mapping.dart',
    'lib/src/services/secure_input/secure_keyboard_mapping_ffi.dart',
    'lib/src/services/secure_input/secure_keyboard_mapping_stub.dart',
  ]) {
    final file = File(path);
    if (!file.existsSync()) {
      violations.add('$path: required production mapping boundary is missing');
      continue;
    }
    final content = await file.readAsString();
    if (content.contains('DirectSecureKeyboardMapping') ||
        content.contains('secure_keyboard_mapping_direct.dart')) {
      violations.add(
        '$path: production mapping must not fall back to Dart scalar tokens',
      );
    }
  }
}

Future<void> _scanDartFile(File file, List<String> violations) async {
  if (!file.existsSync()) {
    violations.add('${file.path}: required secure-input adapter is missing');
    return;
  }
  final lines = await file.readAsLines();
  for (var index = 0; index < lines.length; index += 1) {
    for (final rule in _forbidden) {
      if (rule.$2.hasMatch(lines[index])) {
        violations.add(
          '${file.path}:${index + 1}: ${rule.$1}: ${lines[index].trim()}',
        );
      }
    }
  }
}

Future<void> _checkPlatformPasteBridges(List<String> violations) async {
  const requirements = <String, List<String>>{
    'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureSecretInputPlugin.kt':
        <String>['METHOD_PASTE_CREDENTIAL', 'decodePaste(arguments)'],
    'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureSecretClipboard.kt':
        <String>[
          'SecureSecretNative.editCredentialScalarRange(',
          "characters.fill('\\u0000')",
        ],
    'ios/Runner/SecureSecretInputPlugin.swift': <String>[
      'case "pasteCredential":',
      'editCredentialScalarRange(',
      r'secureZero($0)',
    ],
    'macos/Runner/SecureSecretInputPlugin.swift': <String>[
      'case "pasteCredential":',
      'editCredentialScalarRange(',
      r'secureZero($0)',
    ],
    'windows/runner/secure_secret_channel.cpp': <String>[
      'DecodePaste(call.arguments())',
      'ReadClipboardUtf16(',
      '::SecureZeroMemory(units.data()',
    ],
    'linux/runner/secure_secret_channel.cc': <String>[
      'DecodePaste(arguments, &configuration)',
      'ReadClipboardUtf16(',
      'units.size() * sizeof(gunichar2)',
    ],
  };
  for (final entry in requirements.entries) {
    final file = File(entry.key);
    if (!file.existsSync()) {
      violations.add('${entry.key}: required native paste bridge is missing');
      continue;
    }
    final content = await file.readAsString();
    for (final token in entry.value) {
      if (!content.contains(token)) {
        violations.add('${entry.key}: missing native paste invariant: $token');
      }
    }
    if (content.contains("'text':") || content.contains('"text":')) {
      violations.add('${entry.key}: paste bridge must not return plaintext');
    }
  }
}
