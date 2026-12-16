import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../domain/public_space_error_details.dart';
import '../domain/public_space_limits.dart';
import '../domain/public_space_models.dart';

Future<String?> readPublicSpaceErrorResponseDetails(
  Stream<List<int>> stream, {
  required ToolboxPublicShareCancellationToken? cancellationToken,
}) async {
  final iterator = StreamIterator<List<int>>(stream);
  final builder = BytesBuilder(copy: false);
  final deadline = DateTime.now().add(
    ToolboxPublicShareLimits.errorResponseTimeout,
  );
  var events = 0;
  var truncated = false;
  Object? readError;
  try {
    while (builder.length < ToolboxPublicShareLimits.maxErrorResponseBytes &&
        events < ToolboxPublicShareLimits.maxErrorResponseEvents) {
      cancellationToken?.throwIfCancelled();
      final remaining = deadline.difference(DateTime.now());
      if (remaining <= Duration.zero) {
        throw TimeoutException('Error response detail read timed out.');
      }
      final hasNext = await iterator.moveNext().timeout(remaining);
      if (!hasNext) {
        break;
      }
      events += 1;
      final chunk = iterator.current;
      final available =
          ToolboxPublicShareLimits.maxErrorResponseBytes - builder.length;
      final accepted = chunk.length < available ? chunk.length : available;
      if (accepted > 0) {
        builder.add(Uint8List.fromList(chunk.take(accepted).toList()));
      }
      if (accepted < chunk.length) {
        truncated = true;
        break;
      }
    }
    if (events >= ToolboxPublicShareLimits.maxErrorResponseEvents ||
        builder.length >= ToolboxPublicShareLimits.maxErrorResponseBytes) {
      truncated = true;
    }
  } on ToolboxPublicShareCancelledException {
    rethrow;
  } on Object catch (error) {
    readError = error;
  } finally {
    try {
      await iterator.cancel().timeout(ToolboxPublicShareLimits.cleanupTimeout);
    } on Object {
      // Response cleanup is best-effort and bounded.
    }
  }

  final bytes = builder.takeBytes();
  try {
    final fields = <String>[];
    if (truncated) {
      fields.add('responseBodyTruncated=true');
    }
    if (readError != null) {
      fields.add('responseBodyReadError=${readError.runtimeType}: $readError');
    }
    if (bytes.isNotEmpty) {
      fields.add('responseBody=${utf8.decode(bytes, allowMalformed: true)}');
    }
    return ToolboxPublicSpaceErrorDetails.sanitize(fields.join('\n'));
  } finally {
    wipeSensitiveBytes(bytes);
  }
}
