import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';

import '../../../features/public_space/public_space.dart';
import '../../../features/secure_communication/application/transport_ports.dart';
import '../../../features/secure_communication/domain/communication_artifact.dart';
import '../../../features/secure_communication/domain/transport_capability_models.dart';
import '../../../features/secure_communication/infrastructure/stego/secure_communication_stego_adapter.dart';
import '../../../features/secure_communication/infrastructure/transport/secure_public_carrier_bytes.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/secure_communication_channel_session.dart';
import '../../../services/secure_communication_public_carrier_codec.dart';
import '../../../services/secure_communication_public_carrier_composition.dart';
import '../../../services/secure_communication_public_download.dart';
import '../../../services/toolbox_picker_interaction.dart';
import '../../../services/toolbox_platform_file_picker_interaction.dart';

/// Purpose-bound picker and native prompt ownership for public carrier actions.
final class SecureCommunicationPublicCarrierActions {
  const SecureCommunicationPublicCarrierActions({
    required this.session,
    required this.picker,
    required this.prompt,
    required this.revalidate,
    required this.isCurrent,
  });

  final SecureCommunicationChannelSession session;
  final ToolboxPickerInteractionCoordinator picker;
  final Future<CryptoNativeCredentialHandle?> Function() prompt;
  final Future<void> Function() revalidate;
  final bool Function() isCurrent;

  Future<void> publish(
    SecureCommunicationArtifact artifact,
    ToolboxPublicShareProviderId provider,
  ) async {
    await revalidate();
    if (!SecureCommunicationPublicCarrierComposition
            .publicationCapability
            .usable ||
        artifact.kind == 'snapshot') {
      throw StateError('Public carrier publication is not admitted.');
    }
    final bytes = await _pickCarrier();
    if (bytes == null) throw const SecureTransportCancelledException();
    CryptoNativeCredentialHandle? credential;
    SecureCommunicationStegoLocatorCapability? locator;
    try {
      await revalidate();
      credential = await prompt();
      if (credential == null) throw const SecureTransportCancelledException();
      await revalidate();
      locator = SecureCommunicationPublicCarrierCodec().prepareWrite(
        credential,
      );
      final adapter = SecureCommunicationPublicCarrierComposition.create(
        provider: provider,
        carrierSource: bytes,
        locatorHandle: locator.handle,
        fileName: 'carrier.png',
        mediaType: 'image/png',
        carrierOverwriteConfirmed: true,
      );
      try {
        await session.send(
          artifact: artifact,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.publicCarrier,
            explicitUserChoice: true,
          ),
          publicCarrier: adapter,
        );
      } finally {
        await adapter.close();
      }
    } finally {
      locator?.dispose();
      credential?.dispose();
      SecurePublicCarrierBytes.dispose(bytes);
    }
  }

  Future<void> receive(Uri uri, String? fingerprint) =>
      session.receivePublicCarrier(
        uri: uri,
        expectedSha256: fingerprint,
        download: SecureCommunicationPublicDownload(),
        reveal: (bytes) async {
          final credential = await prompt();
          if (credential == null) {
            throw const SecureTransportCancelledException();
          }
          try {
            await revalidate();
            return await SecureCommunicationPublicCarrierCodec().reveal(
              bytes,
              credential,
            );
          } finally {
            credential.dispose();
          }
        },
      );

  Future<Uint8List?> _pickCarrier() =>
      runPurposeBoundPlatformFilePicker<Uint8List>(
        interactionCoordinator: picker,
        purpose: 'communication-public-carrier',
        picker: () async {
          final result = await FilePicker.pickFiles(
            lockParentWindow: true,
            type: FileType.custom,
            allowedExtensions: const ['png'],
            allowMultiple: false,
            withData: false,
            withReadStream: true,
          );
          return result == null || result.files.isEmpty
              ? null
              : result.files.single;
        },
        materialize: _readCarrier,
        disposeMaterialized: SecurePublicCarrierBytes.dispose,
      );

  Future<Uint8List> _readCarrier(PlatformFile file) async {
    if (file.size <= 0 || file.size > SecurePublicCarrierBytes.maximumBytes) {
      throw const FormatException('Carrier exceeds limit.');
    }
    final stream =
        file.readStream ??
        (file.path == null ? null : File(file.path!).openRead());
    if (stream == null) throw const FormatException('Carrier cannot be read.');
    final builder = BytesBuilder(copy: false);
    final elapsed = Stopwatch()..start();
    try {
      await for (final chunk in stream.timeout(const Duration(seconds: 5))) {
        if (!isCurrent() || elapsed.elapsed > const Duration(seconds: 30)) {
          throw const SecureTransportCancelledException();
        }
        if (builder.length + chunk.length >
            SecurePublicCarrierBytes.maximumBytes) {
          throw const FormatException('Carrier exceeds limit.');
        }
        builder.add(Uint8List.fromList(chunk));
      }
      final bytes = builder.takeBytes();
      if (!isCurrent()) {
        SecurePublicCarrierBytes.dispose(bytes);
        throw const SecureTransportCancelledException();
      }
      const signature = [137, 80, 78, 71, 13, 10, 26, 10];
      if (bytes.length != file.size ||
          bytes.length < signature.length ||
          Iterable<int>.generate(signature.length)
              .any((i) => bytes[i] != signature[i])) {
        SecurePublicCarrierBytes.dispose(bytes);
        throw const FormatException('A PNG carrier is required.');
      }
      return bytes;
    } finally {
      SecurePublicCarrierBytes.dispose(builder.takeBytes());
    }
  }
}
