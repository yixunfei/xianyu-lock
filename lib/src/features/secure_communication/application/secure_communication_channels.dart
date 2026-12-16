// ignore_for_file: prefer_initializing_formals

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';

import '../domain/communication_artifact.dart';
import '../domain/secure_communication_limits.dart';
import 'secure_artifact_composition.dart';
import 'secure_artifact_models.dart';
import 'transport_ports.dart';
import 'transfer_use_cases.dart';

/// The file and carrier channels share the same bounded artifact boundary as
/// the network transports. They remain explicit user operations because a
/// successful write only proves that exact bytes reached the selected target.
abstract interface class SecureCommunicationFileChannelPort {
  Future<void> writeExact(Uint8List bytes);

  Future<Uint8List> readExact();
}

final class SecureCommunicationFileChannel {
  const SecureCommunicationFileChannel(this._port);

  final SecureCommunicationFileChannelPort _port;

  Future<void> exportArtifact(SecureCommunicationArtifact artifact) async {
    final encoded = artifact.encode();
    try {
      if (encoded.isEmpty ||
          encoded.length > SecureCommunicationArtifact.maximumFileBytes) {
        throw const FormatException('Artifact exceeds the file limit.');
      }
      await _port.writeExact(Uint8List.fromList(encoded));
    } finally {
      wipeSensitiveListBestEffort(encoded);
    }
  }

  Future<SecureCommunicationArtifact> importArtifact() async {
    final bytes = await _port.readExact();
    try {
      if (bytes.isEmpty ||
          bytes.length > SecureCommunicationArtifact.maximumFileBytes) {
        throw const FormatException('Artifact exceeds the file limit.');
      }
      return SecureCommunicationArtifact.decode(bytes);
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }
}

/// Application boundary for the media carrier route. It deliberately
/// delegates fingerprinting, reveal verification and public readback to the
/// composition service instead of treating a page handoff as delivery.
final class SecureCommunicationCarrierChannel {
  const SecureCommunicationCarrierChannel({
    required SecureArtifactCompositionService composition,
    required CovertCarrierPort carrierPort,
  }) : _composition = composition,
       _carrierPort = carrierPort;

  final SecureArtifactCompositionService _composition;
  final CovertCarrierPort _carrierPort;

  Future<SecureArtifactCompositionReceipt> embed({
    required OpaqueDeliveryCapsule capsule,
    required P2pStegoLocatorHandle locatorHandle,
    required Object carrierSource,
    int maximumAttempts = 3,
    Duration timeout = const Duration(seconds: 30),
  }) => _composition.embedAndVerify(
    capsule: capsule,
    locatorHandle: locatorHandle,
    carrierSource: carrierSource,
    maximumAttempts: maximumAttempts,
    timeout: timeout,
  );

  Future<OpaqueDeliveryCapsule> reveal({
    required Object carrierSource,
    required P2pStegoLocatorHandle locatorHandle,
    int maximumAttempts = 3,
    Duration timeout = const Duration(seconds: 30),
  }) async {
    if (timeout <= Duration.zero ||
        timeout > const Duration(minutes: 30) ||
        maximumAttempts <= 0 ||
        maximumAttempts > 8) {
      throw SecureArtifactCompositionException(
        SecureArtifactCompositionFailure.invalidRequest,
      );
    }
    return _carrierPort.reveal(
      carrierSource: carrierSource,
      locatorHandle: locatorHandle,
      maximumAttempts: maximumAttempts,
      timeout: timeout,
    );
  }
}

/// In-memory file channel used by host integration tests and by platform
/// adapters that already own an atomic destination.
final class MemorySecureCommunicationFileChannel
    implements SecureCommunicationFileChannelPort {
  Uint8List? _bytes;

  @override
  Future<void> writeExact(Uint8List bytes) async {
    if (bytes.isEmpty ||
        bytes.length > SecureCommunicationLimits.maxCapsuleBytes) {
      throw ArgumentError.value(bytes.length, 'bytes');
    }
    wipeSensitiveListBestEffort(_bytes);
    _bytes = Uint8List.fromList(bytes);
  }

  @override
  Future<Uint8List> readExact() async {
    final bytes = _bytes;
    if (bytes == null) throw StateError('No communication artifact is stored.');
    return Uint8List.fromList(bytes);
  }
}
