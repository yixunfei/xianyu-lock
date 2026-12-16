import 'dart:async';
import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';
import 'package:path/path.dart' as path;
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_public_card_codec.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/send_catalog_port.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/inbox_catalog_port.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/online_card_service.dart';

void require(bool condition, String message) {
  if (!condition) throw StateError(message);
}

/// A subprocess boundary substitutes only for FFI placement, not crypto/storage.
/// Fresh executable names select independent genuine Windows platform stores.
final class OnlineBridge {
  OnlineBridge(this.directory);
  final Directory directory;
  int stages = 0;
  File file(String name) => File(path.join(directory.path, name));
  final _foreground = DynamicLibrary.open('user32.dll')
      .lookupFunction<Int32 Function(Uint32), int Function(int)>(
        'AllowSetForegroundWindow',
      );

  Future<void> run(int role, String stage) async {
    final nonce = Uint8List(8);
    ByteData.sublistView(nonce).setUint64(0, stages + 1);
    final request = file('foreground-request');
    final pending = file('foreground-request.pending');
    await pending.writeAsBytes(nonce, flush: true);
    await pending.rename(request.path);
    final ready = file('foreground-response');
    final clock = Stopwatch()..start();
    while (true) {
      if (await ready.exists() &&
          base64Url.encode(await ready.readAsBytes()) ==
              base64Url.encode(nonce)) {
        break;
      }
      require(
        clock.elapsed < const Duration(seconds: 5),
        'Foreground handoff timed out',
      );
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
    require(_foreground(0xffffffff) != 0, 'Foreground permission unavailable');
    final process = await Process.start(
      file('cvt-online-$role-${path.basename(directory.path)}.exe').path,
      ['--endpoint', directory.path, '$role', stage],
    );
    final stdoutLog = file('logs/$stages-$role-$stage.out').openWrite();
    final stderrLog = file('logs/$stages-$role-$stage.err').openWrite();
    final drains = [
      stdoutLog.addStream(process.stdout),
      stderrLog.addStream(process.stderr),
    ];
    int code;
    try {
      code = await process.exitCode.timeout(const Duration(seconds: 45));
    } on TimeoutException {
      process.kill();
      await process.exitCode.timeout(const Duration(seconds: 5));
      rethrow;
    } finally {
      await Future.wait(drains);
      await stdoutLog.close();
      await stderrLog.close();
    }
    final expected = stage.startsWith('crash_') ? 199 : 0;
    require(
      code == expected,
      'Native stage $role/$stage failed ($code); see private run logs.',
    );
    stages++;
    stdout.writeln('native role=$role stage=$stage passed');
  }

  Future<DurablePublicContactCard> card() async {
    final checkpoint = ByteData.sublistView(
      await file('2-card-checkpoint').readAsBytes(),
    ).getUint64(0);
    return decodeNativePublicCard(
      await file('2-card.json').readAsBytes(),
      checkpoint,
    )!;
  }
}

final class BridgeCatalog
    implements
        SecureCommunicationSendCatalogPort,
        SecureCommunicationInboxCatalogPort {
  BridgeCatalog(this.bridge, this.role, this.kind);
  final OnlineBridge bridge;
  final int role;
  final String kind;

  @override
  Future<SecureCommunicationStoredCatalog> read(String directory) async {
    await bridge.run(role, '${kind}_catalog_read');
    final bytes = await bridge.file('$role-catalog-output').readAsBytes();
    return SecureCommunicationStoredCatalog(
      generation: ByteData.sublistView(bytes).getUint64(0),
      bytes: Uint8List.sublistView(bytes, 8),
    );
  }

  @override
  Future<int> compareAndWrite({
    required String directory,
    required int expectedGeneration,
    required Uint8List bytes,
  }) async {
    final encoded = Uint8List(8 + bytes.length);
    ByteData.sublistView(encoded).setUint64(0, expectedGeneration);
    encoded.setRange(8, encoded.length, bytes);
    await bridge.file('$role-catalog-input').writeAsBytes(encoded, flush: true);
    await bridge.run(role, '${kind}_catalog_write');
    return ByteData.sublistView(
      await bridge.file('$role-catalog-output').readAsBytes(),
    ).getUint64(0);
  }
}

final class BridgeCardCatalog implements PublicContactCardCatalogGateway {
  BridgeCardCatalog(this.bridge);
  final OnlineBridge bridge;
  @override
  Future<DurablePublicContactCard?> read() async {
    await bridge.run(2, 'online_read');
    return bridge.card();
  }

  @override
  Future<DurablePublicContactCardReservation> reserve({
    required Uint8List cardId,
    required Uint8List entryId,
    required int currentSlot,
  }) async {
    require(
      base64Url.encode(cardId) ==
          base64Url.encode(await bridge.file('card-id').readAsBytes()),
      'Card binding mismatch',
    );
    require(
      base64Url.encode(entryId) ==
          base64Url.encode(await bridge.file('generation').readAsBytes()),
      'Entry binding mismatch',
    );
    await bridge.run(2, 'online_reserve');
    return DurablePublicContactCardReservation(
      card: await bridge.card(),
      result: PublicContactCardReservationResult.reserved,
    );
  }

  @override
  Future<DurablePublicContactCard> publish({
    required int currentSlot,
    required int expiresAtSlot,
    int entryCount = 4,
    bool rotate = false,
    OnlineCardService? service,
  }) => throw UnsupportedError('Use native publication stage');
  @override
  Future<DurablePublicContactCard> reject({
    required Uint8List cardId,
    required Uint8List entryId,
    required PublicContactCardBurnReason reason,
  }) => throw StateError(
    'Unexpected rejection in happy-path integrated run: $reason',
  );
}
