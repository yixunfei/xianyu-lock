import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/secure_artifact_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transfer_use_cases.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_public_carrier_transport.dart';

final publicCapsule = OpaqueDeliveryCapsule(Uint8List.fromList([3, 4, 5]));
P2pStegoLocatorHandle publicLocator() => P2pStegoLocatorHandle(
  nativeHandle: Object(),
  binding: Uint8List.fromList(List.filled(32, 7)),
);
const publicSelection = SecureTransportSelection(
  kind: SecureTransportKind.publicCarrier,
  explicitUserChoice: true,
);

final class TestPublicCarrier implements CovertCarrierPort {
  Completer<Object>? embedding;
  Uint8List? embedded;
  Uint8List? source;
  bool wrongReveal = false;
  void Function()? onEmbed;
  int reveals = 0;

  @override
  Future<Object> embed({
    required OpaqueDeliveryCapsule capsule,
    required P2pStegoLocatorHandle locatorHandle,
    required Object carrierSource,
  }) async {
    source = carrierSource as Uint8List;
    onEmbed?.call();
    if (embedding != null) return embedding!.future;
    return embedded = Uint8List.fromList([42, ...capsule.bytes]);
  }

  @override
  Future<OpaqueDeliveryCapsule> reveal({
    required Object carrierSource,
    required P2pStegoLocatorHandle locatorHandle,
    required int maximumAttempts,
    required Duration timeout,
  }) async {
    reveals++;
    return OpaqueDeliveryCapsule(
      Uint8List.fromList(
        wrongReveal ? [9, 9, 9] : (carrierSource as Uint8List).sublist(1),
      ),
    );
  }

  @override
  Future<bool> verifyWrittenCarrier(Object carrierSource) async =>
      carrierSource is Uint8List &&
      carrierSource.isNotEmpty &&
      carrierSource.first == 42;
}

final class TestPublicSession implements SecurePublicBlobSession {
  final uploadEntered = Completer<void>();
  final downloadEntered = Completer<void>();
  Completer<Uri>? uploadResult;
  Completer<Object>? downloadResult;
  Uint8List? uploadedReference;
  Uint8List? uploadedCopy;
  Uint8List? downloaded;
  bool tamper = false;
  bool ignoreCancellation = false;
  bool failCleanup = false;
  bool cancelled = false;
  bool closed = false;
  final closedSignal = Completer<void>();
  int uploads = 0;
  int downloads = 0;
  static final uri = Uri.parse('https://filebin.net/bin/carrier.png');

  @override
  Future<Uri> upload({
    required Object carrier,
    required bool currentOperationConfirmed,
  }) async {
    if (!currentOperationConfirmed) throw StateError('Missing confirmation.');
    uploads++;
    uploadedReference = carrier as Uint8List;
    uploadedCopy = Uint8List.fromList(uploadedReference!);
    uploadEntered.complete();
    return uploadResult == null ? uri : uploadResult!.future;
  }

  @override
  Future<Object> download({
    required Uri uri,
    required int maximumBytes,
    required Duration timeout,
  }) async {
    downloads++;
    downloadEntered.complete();
    if (downloadResult != null) return downloadResult!.future;
    downloaded = Uint8List.fromList(uploadedCopy!);
    if (tamper) downloaded![0] ^= 1;
    return downloaded!;
  }

  @override
  void cancel() {
    cancelled = true;
    if (ignoreCancellation) return;
    if (uploadResult != null && !uploadResult!.isCompleted) {
      uploadResult!.completeError(const SecureTransportCancelledException());
    }
    if (downloadResult != null && !downloadResult!.isCompleted) {
      downloadResult!.completeError(const SecureTransportCancelledException());
    }
  }

  @override
  Future<void> close() async {
    closed = true;
    if (!closedSignal.isCompleted) closedSignal.complete();
    if (failCleanup) throw StateError('Provider cleanup failed.');
  }
}

SecurePublicCarrierTransportAdapter publicAdapter(
  TestPublicCarrier carrier,
  SecurePublicBlobSession Function() openSession,
) => SecurePublicCarrierTransportAdapter.forTesting(
  carrierPort: carrier,
  locatorHandle: publicLocator(),
  carrierSource: Uint8List.fromList([8, 8, 8]),
  openSession: openSession,
);

Future<TransportDispatchReceipt> sendPublic(
  SecurePublicCarrierTransportAdapter adapter, {
  Duration total = const Duration(seconds: 2),
  Duration idle = const Duration(seconds: 1),
}) => adapter.sendExact(
  capsule: publicCapsule,
  selection: publicSelection,
  totalTimeout: total,
  idleTimeout: idle,
);
