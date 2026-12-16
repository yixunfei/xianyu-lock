import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../domain/communication_artifact.dart';
import 'communication_operation_result.dart';

/// Validates routing before invoking any native credential or mutation. Native
/// authentication, expiry, replay and transaction admission still run afterward.
final class CommunicationArtifactReceiver {
  const CommunicationArtifactReceiver({
    required this.revalidate,
    required this.receive,
    required this.target,
  });
  final Future<void> Function() revalidate;
  final Future<void> Function(SecureCommunicationArtifact) receive;
  final CommunicationArtifactTarget Function() target;

  Future<void> acceptText(String text) async =>
      accept(SecureCommunicationArtifact.decodeText(text));

  Future<void> acceptBytes(Uint8List bytes) async =>
      accept(SecureCommunicationArtifact.decode(bytes));

  Future<void> accept(SecureCommunicationArtifact artifact) async {
    await prepare(artifact);
    await receive(artifact);
  }

  Future<void> prepare(SecureCommunicationArtifact artifact) async {
    target().validate(artifact);
    await revalidate();
    target().validate(artifact);
  }
}

final class CommunicationArtifactTarget {
  const CommunicationArtifactTarget({
    this.generation,
    required this.role,
    required this.hasSession,
    required this.hasPeerInvitation,
    required this.recoveryRequired,
  });
  final Uint8List? generation;
  final int role;
  final bool hasSession;
  final bool hasPeerInvitation;
  final bool recoveryRequired;

  void validate(SecureCommunicationArtifact artifact) {
    final current = generation;
    final matches =
        current != null &&
        base64Url.encode(current) == base64Url.encode(artifact.generation);
    if (artifact.kind == 'invitation') {
      if (hasSession ||
          hasPeerInvitation ||
          (current != null && (!matches || artifact.senderRole == role)) ||
          (current == null && artifact.senderRole != 1)) {
        throw CommunicationOperationIssue.sessionMismatch;
      }
      return;
    }
    if (!hasSession ||
        !matches ||
        (artifact.kind == 'snapshot'
            ? artifact.senderRole != role
            : artifact.senderRole == role)) {
      throw CommunicationOperationIssue.sessionMismatch;
    }
    if (recoveryRequired) throw CommunicationOperationIssue.recoveryRequired;
  }
}

/// Limits both idle time and wall time, including a peer that keeps dripping
/// bytes below the idle timeout. Cancels the underlying subscription on exit.
Future<Uint8List> readCommunicationArtifactStream(
  Stream<List<int>> stream, {
  required bool Function() isCurrent,
  Duration idleTimeout = const Duration(seconds: 10),
  Duration totalTimeout = const Duration(seconds: 30),
  int maximumBytes = SecureCommunicationArtifact.maximumFileBytes,
}) async {
  if (idleTimeout <= Duration.zero ||
      totalTimeout <= Duration.zero ||
      maximumBytes <= 0 ||
      maximumBytes > SecureCommunicationArtifact.maximumFileBytes) {
    throw ArgumentError('Invalid artifact read budget.');
  }
  final done = Completer<Uint8List>();
  final builder = BytesBuilder(copy: false);
  final timer = Timer(totalTimeout, () {
    if (!done.isCompleted) {
      done.completeError(TimeoutException('Artifact read'));
    }
  });
  final subscription = stream
      .timeout(idleTimeout)
      .listen(
        (chunk) {
          if (done.isCompleted) return;
          if (!isCurrent()) {
            done.completeError(CommunicationOperationIssue.cancelled);
          } else if (chunk.length > maximumBytes - builder.length) {
            done.completeError(
              const FormatException('Artifact exceeds limit.'),
            );
          } else {
            builder.add(chunk);
          }
        },
        onError: (Object error, StackTrace stack) {
          if (!done.isCompleted) done.completeError(error, stack);
        },
        onDone: () {
          if (!done.isCompleted) {
            if (!isCurrent()) {
              done.completeError(CommunicationOperationIssue.cancelled);
            } else {
              done.complete(builder.takeBytes());
            }
          }
        },
      );
  try {
    return await done.future;
  } finally {
    timer.cancel();
    unawaited(subscription.cancel());
  }
}
