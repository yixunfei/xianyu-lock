import 'dart:io';

import 'architecture/dart_structure_scanner.dart';

final class _BoundaryRule {
  const _BoundaryRule(
    this.name,
    this.pattern,
    this.remediation, {
    this.pathPattern,
  });

  final String name;
  final RegExp pattern;
  final String remediation;
  final RegExp? pathPattern;

  bool appliesTo(String path) => pathPattern?.hasMatch(path) ?? true;
}

final class _Violation {
  const _Violation(this.rule, this.path, this.line, this.excerpt);

  final _BoundaryRule rule;
  final String path;
  final int line;
  final String excerpt;
}

final _vaultPlaintextDetailRule = _BoundaryRule(
  'Vault or Authenticator plaintext detail field',
  RegExp(
    r'\bString\??\s+_?(?:title|username|url|hint|notes|secret|issuer|'
    r'accountName|base32Secret)\b',
    caseSensitive: false,
  ),
  'Use a typed credential handle plus non-secret presence metadata.',
  pathPattern: RegExp(
    r'^lib/src/(?:services/password_vault_v1|'
    r'features/authenticator/infrastructure)/',
  ),
);

final _vaultDisplayMetadataFieldPattern = RegExp(
  r'\bString\??\s+_?(title|username|url|hint|notes)\b',
  caseSensitive: false,
);

const _vaultDisplayMetadataTypes = <String, Set<String>>{
  'lib/src/services/password_vault_v1/password_vault_v1_models.dart': {
    'PasswordVaultV1RecordMetadata',
  },
  'lib/src/services/password_vault_v1/password_vault_v1_import.dart': {
    'PasswordVaultV1ImportPreviewRow',
  },
};

final _rules = <_BoundaryRule>[
  _BoundaryRule(
    'legacy Dart plaintext copy',
    RegExp(r'copyToDartStringForLegacyUse|copyPlainTextForImmediateUse'),
    'Use an opaque native credential/secret handle.',
  ),
  _BoundaryRule(
    'String credential declaration',
    RegExp(
      r'\bString\??\s+_?(?:password|masterPassword|passphrase)\b',
      caseSensitive: false,
    ),
    'Accept a typed native handle instead of String.',
  ),
  _BoundaryRule(
    'Dart byte password API',
    RegExp(r'\bUint8List\s+_?password\b', caseSensitive: false),
    'Keep password bytes in a locked native region.',
  ),
  _BoundaryRule(
    'String private-key declaration',
    RegExp(
      r'\bString\??\s+_?(?:privateKey(?:Text|Pem)?|'
      r'signingPrivateKeyText|recipientPrivateKeyText)\b',
      caseSensitive: false,
    ),
    'Represent private keys with CryptoNativeAsymmetricKey.',
  ),
  _BoundaryRule(
    'Dart byte private-key declaration',
    RegExp(
      r'\bUint8List\s+_?(?:privateKey(?:Bytes)?|'
      r'signingPrivateKey(?:Bytes)?|recipientPrivateKey(?:Bytes)?)\b',
      caseSensitive: false,
    ),
    'Keep private-key bytes inside the native key/file boundary.',
  ),
  _BoundaryRule(
    'legacy native secret byte copy',
    RegExp(r'cvtCryptoSecretCopy|cvt_crypto_secret_copy'),
    'Remove byte-copy exports from the production ABI.',
  ),
  _BoundaryRule(
    'Dart view-key byte borrow',
    RegExp(r'borrowViewKeyForInternalUse'),
    'Keep the view key behind a typed Rust handle.',
  ),
  _BoundaryRule(
    'password JSON field',
    RegExp(r'''(?:decoded|json|map)\s*\[\s*['"]password['"]\s*\]'''),
    'Use the strict Rust binary secret-record codec.',
  ),
  _BoundaryRule(
    'native handle isolate transfer adapter',
    RegExp(
      r'borrowNativeCredentialHandleForIsolate|'
      r'releasePasswordVaultSessionForIsolate|'
      r'adoptPasswordVaultSessionFromIsolate|'
      r'destroyPasswordVaultSessionFromIsolate',
    ),
    'Keep credential, key, and session handles on their owning Dart isolate.',
  ),
  _vaultPlaintextDetailRule,
];

final _isolateRawHandleRule = _BoundaryRule(
  'raw native handle in isolate worker',
  RegExp(r'(?!)'),
  'Replace the Dart isolate transfer with a Rust-owned background job and '
      'non-secret poll result.',
);

final _jsonHandleRule = _BoundaryRule(
  'native handle JSON serialization',
  RegExp(r'(?!)'),
  'Keep native handles out of JSON and use an in-process typed adapter.',
);

final _integerHandleAdoptionRule = _BoundaryRule(
  'integer credential-handle adoption outside FFI adapter',
  RegExp(
    r'\b(?:CryptoNativeCredentialHandleFfi\s*\.\s*adopt|'
    r'CryptoNative\s*\.\s*adoptNativeCredentialHandle)\b',
  ),
  'Adopt raw credential handles only in the audited native FFI adapters.',
);

final _rawHandleUsageRule = _BoundaryRule(
  'raw native handle outside an audited native bridge',
  RegExp(r'handleForNativePlatformUse'),
  'Keep raw native handle access inside the exact audited FFI or platform '
      'bridge allowlist.',
);

final _isolatePrimitivePattern = RegExp(
  r'\b(?:Isolate\.(?:run|spawn)|SendPort|ReceivePort|compute\s*\()',
);
final _rawHandlePattern = RegExp(
  r'handleForNativePlatformUse|'
  r'''['"](?:handle|credentialHandle|keyHandle|sessionHandle)['"]\s*:''',
);
final _jsonCodecPattern = RegExp(r'\b(?:jsonEncode|jsonDecode)\s*\(');
const _rawCredentialAdoptionAllowedPaths = <String>{
  // Derivation bridges adopt only protected results from Rust-owned jobs or
  // authenticated platform bindings; neither serializes secret material.
  'lib/src/features/password_derivation/infrastructure/password_derivation_native_ffi.dart',
  'lib/src/features/password_derivation/infrastructure/password_derivation_biometrics.dart',
  'lib/src/features/text_steganography/infrastructure/'
      'text_steganography_native_ffi.dart',
  'lib/src/features/text_steganography/infrastructure/'
      'text_steganography_native_job_ffi.dart',
  'lib/src/services/crypto_native/crypto_native_credential_handle_ffi.dart',
  'lib/src/services/crypto_native/crypto_native_ffi.dart',
  'lib/src/services/crypto_native/crypto_native_vault_v1_ffi.dart',
  'lib/src/services/password_vault_biometric/'
      'password_vault_biometric_protocol.dart',
  'lib/src/features/authenticator/infrastructure/otpauth/'
      'authenticator_native_otpauth_codec.dart',
  'lib/src/services/secure_input/secure_input_session_factory_ffi.dart',
  'lib/src/services/secure_secret/secure_secret_protocol_codec.dart',
};
const _rawHandleUsageAllowedPaths = <String>{
  'lib/src/features/password_derivation/infrastructure/password_derivation_native_ffi.dart',
  'lib/src/features/password_derivation/infrastructure/password_derivation_biometrics.dart',
  'lib/src/core/security/opaque_crypto_key.dart',
  'lib/src/features/text_steganography/infrastructure/'
      'text_steganography_native_ffi.dart',
  'lib/src/features/text_steganography/infrastructure/'
      'text_steganography_native_job_ffi.dart',
  'lib/src/services/crypto_native/crypto_native_credential_handle_ffi.dart',
  'lib/src/services/crypto_native/crypto_native_ffi.dart',
  'lib/src/services/crypto_native/crypto_native_jpeg_probe_ffi.dart',
  'lib/src/services/crypto_native/crypto_native_models.dart',
  'lib/src/services/crypto_native/crypto_native_protected_key_ffi.dart',
  'lib/src/services/crypto_native/crypto_native_vault_v1_ffi.dart',
  'lib/src/services/password_vault_biometric_binding.dart',
  'lib/src/services/toolbox_secure_secret.dart',
};

// Only the native ABI adapters below may unwrap a communication reference.
// A different raw expression in the same file is still a violation. Domain
// models expose only the non-sendable reference, never the integer.
const _commBridge =
    'lib/src/features/secure_communication/infrastructure/native/secure_communication_';
const _referenceBridges = <String>{
  '${_commBridge}attachments.dart',
  '${_commBridge}invitation_exchange.dart',
  '${_commBridge}native_durable_job.dart',
  '${_commBridge}native_durable_pairing.dart',
  '${_commBridge}native_ffi_support.dart',
  '${_commBridge}native_identity_part.dart',
  '${_commBridge}native_public_cards.dart',
  '${_commBridge}native_session_part.dart',
  '${_commBridge}native_snapshot_part.dart',
  '${_commBridge}online_return.dart',
  '${_commBridge}pairing_setup.dart',
  '${_commBridge}protected_identity_recovery.dart',
  '${_commBridge}quic_abi.dart',
  'lib/src/features/secure_communication/infrastructure/platform/secure_communication_pairing_ceremony.dart',
};

// The adopting constructors validate protected secret kind and metadata.
// Each adapter owns its FFI result until it explicitly transfers ownership.
const _nativeResultAdoptions = <String, String>{
  '${_commBridge}attachments.dart':
      'CryptoNative.adoptNativeCredentialHandle(result.message),',
  '${_commBridge}invitation_exchange.dart':
      'exchangeKey: CryptoNativeCredentialHandleFfi.adopt(result.key),',
  '${_commBridge}native_durable_job.dart':
      'credential = CryptoNative.adoptNativeCredentialHandle(protectedHandle);',
  '${_commBridge}native_message_part.dart': 'credential = CryptoNative.adoptNativeCredentialHandle(transferredHandle);',
  '${_commBridge}protected_identity_recovery.dart':
      'CryptoNativeCredentialHandleFfi.adopt(output.key),',
};

const _nativeBridgeReads = <String, String>{
  'lib/src/core/security/communication_native_reference.dart':
      'int get handleForNativePlatformUse {',
  '${_commBridge}attachments.dart':
      'message: lease?.handleForNativePlatformUse ?? 0,',
  '${_commBridge}invitation_exchange.dart':
      'final secret = lease?.handleForNativePlatformUse ?? 0;',
  '${_commBridge}native_message_part.dart':
      '..plaintextHandle = credential.handleForNativePlatformUse',
  '${_commBridge}native_protected_message.dart':
      '() => credentialForNativeUse.handleForNativePlatformUse,',
  '${_commBridge}protected_identity_recovery.dart':
      'borrowed.handleForNativePlatformUse,',
  'lib/src/services/toolbox_secure_secret_action_operations.dart':
      "'handle': lease.handleForNativePlatformUse,",
};

bool _isNativeReferenceRead(String path, List<String> lines, int index) {
  final line = lines[index].trim();
  if (_nativeBridgeReads[path] == line) return true;
  if (!_referenceBridges.contains(path)) return false;
  final joined = line.startsWith('.handleForNativePlatformUse') && index > 0
      ? lines[index - 1].trim() + line
      : line;
  if (!joined.contains('.nativeReference.handleForNativePlatformUse') ||
      _rawHandleUsageRule.pattern.allMatches(joined).length != 1) {
    return false;
  }
  return RegExp(
    r'^(?:(?:final (?:identityHandle|handle) = |(?:\.\.)?(?:identity|localIdentityHandle)[:= ]+|_spec\(1[25], message: ))?(?:_?identity|invitation|admission|plaintext|message)?\.nativeReference\.handleForNativePlatformUse(?:[;,]|\),)?$',
  ).hasMatch(joined);
}

String _normalizePath(String path) => path.replaceAll('\\', '/');

List<int> integerCredentialHandleAdoptionViolationLineIndexesForTesting({
  required String normalizedPath,
  required String source,
}) {
  final path = _normalizePath(normalizedPath);
  if (_rawCredentialAdoptionAllowedPaths.contains(path)) {
    return const <int>[];
  }
  final lines = source.split('\n');
  return _matchingLineIndexes(source, _integerHandleAdoptionRule.pattern)
      .where((line) => lines[line].trim() != _nativeResultAdoptions[path])
      .toList();
}

List<int> rawNativeHandleViolationLineIndexesForTesting({
  required String normalizedPath,
  required String source,
}) {
  final path = _normalizePath(normalizedPath);
  if (_rawHandleUsageAllowedPaths.contains(path)) {
    return const <int>[];
  }
  final lines = source.split('\n');
  return <int>[
    for (var index = 0; index < lines.length; index += 1)
      if (_rawHandleUsageRule.pattern.hasMatch(lines[index]) &&
          !_isNativeReferenceRead(path, lines, index))
        index,
  ];
}

List<int> vaultPlaintextDetailViolationLineIndexesForTesting({
  required String normalizedPath,
  required String source,
}) {
  final path = _normalizePath(normalizedPath);
  if (!_vaultPlaintextDetailRule.appliesTo(path)) {
    return const <int>[];
  }
  final allowedLines = _vaultDisplayMetadataLineIndexes(
    normalizedPath: path,
    source: source,
  );
  final lines = source.split('\n');
  return <int>[
    for (var index = 0; index < lines.length; index += 1)
      if (_vaultPlaintextDetailRule.pattern.hasMatch(lines[index]) &&
          !_isAllowedVaultDisplayMetadataLine(
            lines[index],
            index,
            allowedLines,
          ))
        index,
  ];
}

Future<void> main(List<String> arguments) async {
  if (arguments.isNotEmpty) {
    stderr.writeln('Usage: dart run scripts/check_credential_boundary.dart');
    exitCode = 64;
    return;
  }
  final root = Directory('lib');
  if (!root.existsSync()) {
    stderr.writeln('Run this audit from the repository root.');
    exitCode = 66;
    return;
  }
  final violations = await _scan(root);
  if (violations.isEmpty) {
    stdout.writeln('Credential memory boundary audit passed.');
    return;
  }
  stderr.writeln(
    'Credential memory boundary audit failed: ${violations.length} violation(s).',
  );
  for (final violation in violations.take(250)) {
    stderr.writeln(
      '${violation.path}:${violation.line}: ${violation.rule.name}: '
      '${violation.excerpt}',
    );
  }
  if (violations.length > 250) {
    stderr.writeln('... ${violations.length - 250} additional violation(s).');
  }
  stderr.writeln('Required end state: ${_remediationSummary()}');
  exitCode = 1;
}

Future<List<_Violation>> _scan(Directory root) async {
  final violations = <_Violation>[];
  await for (final entity in root.list(recursive: true, followLinks: false)) {
    if (entity is! File || !entity.path.endsWith('.dart')) {
      continue;
    }
    final normalizedPath = entity.path.replaceAll('\\', '/');
    final lines = await entity.readAsLines();
    final source = lines.join('\n');
    final vaultPlaintextDetailLines =
        vaultPlaintextDetailViolationLineIndexesForTesting(
          normalizedPath: normalizedPath,
          source: source,
        ).toSet();
    for (var index = 0; index < lines.length; index += 1) {
      final line = lines[index];
      for (final rule in _rules) {
        final isVaultPlaintextViolation =
            !identical(rule, _vaultPlaintextDetailRule) ||
            vaultPlaintextDetailLines.contains(index);
        if (isVaultPlaintextViolation &&
            rule.appliesTo(normalizedPath) &&
            rule.pattern.hasMatch(line)) {
          violations.add(
            _Violation(rule, normalizedPath, index + 1, line.trim()),
          );
        }
      }
    }
    final integerAdoptionLines =
        integerCredentialHandleAdoptionViolationLineIndexesForTesting(
          normalizedPath: normalizedPath,
          source: source,
        );
    for (final line in integerAdoptionLines) {
      violations.add(
        _Violation(
          _integerHandleAdoptionRule,
          normalizedPath,
          line + 1,
          lines[line].trim(),
        ),
      );
    }
    if (_isolatePrimitivePattern.hasMatch(source) &&
        _rawHandlePattern.hasMatch(source)) {
      final line = _firstMatchingLine(lines, _rawHandlePattern);
      violations.add(
        _Violation(
          _isolateRawHandleRule,
          normalizedPath,
          line + 1,
          lines[line].trim(),
        ),
      );
    }
    if (_jsonCodecPattern.hasMatch(source) &&
        _rawHandlePattern.hasMatch(source)) {
      final line = _firstMatchingLine(lines, _rawHandlePattern);
      violations.add(
        _Violation(
          _jsonHandleRule,
          normalizedPath,
          line + 1,
          lines[line].trim(),
        ),
      );
    }
    final rawHandleLines = rawNativeHandleViolationLineIndexesForTesting(
      normalizedPath: normalizedPath,
      source: source,
    );
    for (final line in rawHandleLines) {
      violations.add(
        _Violation(
          _rawHandleUsageRule,
          normalizedPath,
          line + 1,
          lines[line].trim(),
        ),
      );
    }
  }
  return violations;
}

Set<int> _vaultDisplayMetadataLineIndexes({
  required String normalizedPath,
  required String source,
}) {
  final allowedTypes = _vaultDisplayMetadataTypes[normalizedPath];
  if (allowedTypes == null || allowedTypes.isEmpty) {
    return const <int>{};
  }
  final structure = DartStructureScanner(source).scan();
  final allowedLines = <int>{};
  for (final declaration in structure.declarations) {
    if (declaration.kind != DeclarationKind.type ||
        !allowedTypes.contains(declaration.name)) {
      continue;
    }
    for (
      var line = declaration.startLine - 1;
      line < declaration.endLine;
      line += 1
    ) {
      allowedLines.add(line);
    }
  }
  return allowedLines;
}

bool _isAllowedVaultDisplayMetadataLine(
  String line,
  int lineIndex,
  Set<int> allowedLines,
) {
  if (!allowedLines.contains(lineIndex)) {
    return false;
  }
  final allDetailMatches = _vaultPlaintextDetailRule.pattern.allMatches(line);
  if (allDetailMatches.isEmpty) {
    return false;
  }
  final displayMatches = _vaultDisplayMetadataFieldPattern.allMatches(line);
  return displayMatches.length == allDetailMatches.length;
}

int _firstMatchingLine(List<String> lines, RegExp pattern) {
  final index = lines.indexWhere(pattern.hasMatch);
  return index < 0 ? 0 : index;
}

List<int> _matchingLineIndexes(String source, RegExp pattern) {
  final indexes = <int>{};
  for (final match in pattern.allMatches(source)) {
    indexes.add('\n'.allMatches(source.substring(0, match.start)).length);
  }
  return indexes.toList(growable: false);
}

String _remediationSummary() => <_BoundaryRule>[
  ..._rules,
  _isolateRawHandleRule,
  _jsonHandleRule,
  _integerHandleAdoptionRule,
  _rawHandleUsageRule,
].map((rule) => rule.remediation).toSet().join(' ');
