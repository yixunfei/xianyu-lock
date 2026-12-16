import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';

/// Redacts a URL or filesystem path without retaining host names, file names,
/// credentials, query parameters, or directory metadata.
String redactAudioPlayerSourceForLog(String value) {
  final trimmed = value.trim();
  if (trimmed.isEmpty) {
    return '';
  }
  final isWindowsDrivePath = RegExp(r'^[A-Za-z]:[\\/]').hasMatch(trimmed);
  if (isWindowsDrivePath ||
      trimmed.startsWith('/') ||
      trimmed.startsWith('\\')) {
    return 'local-file';
  }
  final uri = Uri.tryParse(trimmed);
  if (uri != null && uri.hasScheme && uri.scheme != 'file') {
    return uri.host.isEmpty ? '${uri.scheme}:\u2026' : '${uri.scheme}://\u2026';
  }
  return 'local-file';
}

Map<String, Object?> sanitizeAudioPlayerLogData(Map<String, Object?> data) {
  const allowedStringKeys = <String>{
    'code',
    'error',
    'mimeType',
    'reason',
    'state',
    'strategy',
  };
  final sanitized = <String, Object?>{};
  for (final entry in data.entries) {
    final value = entry.value;
    if (value == null || value is num || value is bool) {
      sanitized[entry.key] = value;
    } else if (value is String && allowedStringKeys.contains(entry.key)) {
      sanitized[entry.key] = value.length <= 128
          ? value
          : '${value.substring(0, 128)}\u2026';
    } else if (value is String) {
      sanitized[entry.key] = '<redacted-string:${value.length}>';
    } else {
      sanitized[entry.key] = '<${value.runtimeType}>';
    }
  }
  return sanitized;
}

String audioPlayerErrorForLog(Object error) {
  return switch (error) {
    PlatformException(:final code) => 'PlatformException($code)',
    FileSystemException(:final osError) =>
      'FileSystemException(${osError?.errorCode ?? 'unknown'})',
    TimeoutException() => 'TimeoutException',
    _ => error.runtimeType.toString(),
  };
}

String? extractAudioPlayerSourcePathHint(Map<String, Object?> data) {
  const candidateKeys = <String>[
    'trackAssetPath',
    'assetPath',
    'filePath',
    'path',
    'sourcePath',
    'url',
  ];
  for (final key in candidateKeys) {
    final raw = data[key];
    if (raw is! String) {
      continue;
    }
    final value = raw.trim();
    if (value.isNotEmpty) {
      return redactAudioPlayerSourceForLog(value);
    }
  }
  return null;
}
