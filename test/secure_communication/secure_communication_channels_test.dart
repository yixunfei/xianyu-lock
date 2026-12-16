import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/secure_communication_channels.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';

void main() {
  test('file channel round-trips an exact bounded artifact', () async {
    final channel = SecureCommunicationFileChannel(
      MemorySecureCommunicationFileChannel(),
    );
    final artifact = SecureCommunicationArtifact(
      kind: 'message',
      generation: Uint8List.fromList(List<int>.filled(16, 7)),
      senderRole: 1,
      slot: 10,
      bytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
    );

    await channel.exportArtifact(artifact);
    final restored = await channel.importArtifact();

    expect(restored.kind, artifact.kind);
    expect(restored.generation, orderedEquals(artifact.generation));
    expect(restored.senderRole, artifact.senderRole);
    expect(restored.slot, artifact.slot);
    expect(restored.bytes, orderedEquals(artifact.bytes));
  });

  test('file channel rejects an empty read before decoding', () async {
    final channel = SecureCommunicationFileChannel(
      _FixedFilePort(Uint8List(0)),
    );

    expect(channel.importArtifact, throwsFormatException);
  });
}

final class _FixedFilePort implements SecureCommunicationFileChannelPort {
  _FixedFilePort(this.bytes);

  final Uint8List bytes;

  @override
  Future<Uint8List> readExact() async => Uint8List.fromList(bytes);

  @override
  Future<void> writeExact(Uint8List bytes) async {}
}
