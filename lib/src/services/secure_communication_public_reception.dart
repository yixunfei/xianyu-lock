import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';

import '../features/secure_communication/application/transport_ports.dart';
import 'secure_communication_durable_reception.dart';
import '../features/secure_communication/infrastructure/transport/secure_public_carrier_bytes.dart';
import 'secure_communication_channel_task.dart';
import 'secure_communication_public_download.dart';

/// Downloads and extracts once; only ciphertext enters the authenticated inbox.
final class SecureCommunicationPublicReception {
  SecureCommunicationPublicReception({
    required this.inbox,
    required this.isCurrent,
  });

  final SecureCommunicationDurableReception inbox;
  final bool Function() isCurrent;
  bool get pending => inbox.pending;

  Future<void> restore(SecureCommunicationChannelTask task) =>
      inbox.restore(task);
  Future<void> verify(SecureCommunicationChannelTask task) =>
      inbox.verify(task);
  Future<void> discard(SecureCommunicationChannelTask task) =>
      inbox.discard(task);
  void dispose() => inbox.dispose();

  Future<void> load({
    required SecureCommunicationChannelTask task,
    required Uri uri,
    required SecureCommunicationPublicDownload download,
    required Future<OpaqueDeliveryCapsule> Function(Uint8List) reveal,
    String? expectedSha256,
  }) async {
    if (pending) throw StateError('Pending public reception must be settled.');
    task.abort = download.close;
    Uint8List? carrier;
    try {
      carrier = await download.fetch(uri, expectedSha256: expectedSha256);
      task.check(isCurrent());
      final capsule = await reveal(carrier);
      task.check(isCurrent());
      final bytes = capsule.bytes;
      try {
        await inbox.retain(bytes, task);
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
    } finally {
      if (carrier != null) SecurePublicCarrierBytes.dispose(carrier);
      await download.close();
    }
    await verify(task);
  }
}
