import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_composition.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

const _selection = SecureTransportSelection(
  kind: SecureTransportKind.airGap,
  explicitUserChoice: true,
);

void main() {
  _FileTransportTests().register();
}

final class _FileTransportTests {
  late Directory directory;
  late File destination;
  late AtomicSecureFileDeliveryTarget target;
  void register() {
    setUp(() async {
      directory = await Directory.systemTemp.createTemp('cvt-file-lifecycle-');
      destination = File(path.join(directory.path, 'message.cvtcomm'));
      target = AtomicSecureFileDeliveryTarget(
        destinationPath: destination.path,
      );
    });
    tearDown(() => directory.delete(recursive: true));
    _registerAtomicTests();
    _registerOwnershipTests();
    _registerBudgetTests();
  }

  void _registerAtomicTests() {
    test('mid-write cancellation preserves existing destination and removes staging', () async {
      await destination.writeAsBytes([9, 8, 7]);
      Future<void>? cancellation;
      final bytes = Uint8List(64 * 1024)..fillRange(0, 64 * 1024, 42);
      final progress = <int>[];
      await expectLater(
        target.writeExact(
          bytes,
          'cancel-first',
          onProgress: (count) {
            progress.add(count);
            cancellation ??= target.cancelWrite('cancel-first');
          },
        ),
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await cancellation;
      expect(progress, [16 * 1024]);
      expect(await destination.readAsBytes(), [9, 8, 7]);
      expect((await directory.list().toList()).map((e) => e.path), [
        destination.path,
      ]);
      await target.writeExact(bytes, 'retry-next', onProgress: (_) {});
      expect(await destination.readAsBytes(), bytes);
    });

    test(
      'registry cancels a real file write using its pre-receipt operation ID',
      () async {
        final adapter = SecureFileTransportAdapter(target: target);
        final registry = SecureTransportRegistry([adapter]);
        StreamSubscription<SecureTransportProgress>? subscription;
        Future<void>? cancellation;
        final pending = registry.sendExact(
          capsule: OpaqueDeliveryCapsule(Uint8List(1024 * 1024)),
          selection: _selection,
          totalTimeout: const Duration(seconds: 3),
          idleTimeout: const Duration(seconds: 2),
          onOperationStarted: (id) {
            subscription = registry.watchProgress(id).listen((value) {
              if (value.bytesTransferred > 0) {
                cancellation ??= registry.cancel(id);
              }
            });
          },
        );
        await expectLater(
          pending,
          throwsA(isA<SecureTransportCancelledException>()),
        );
        await cancellation;
        await subscription?.cancel();
        expect(await destination.exists(), isFalse);
        expect(await directory.list().toList(), isEmpty);
      },
    );
  }

  void _registerOwnershipTests() {
    test('corrupt staging readback cannot replace the destination', () async {
      await destination.writeAsBytes([9, 8, 7]);
      final bytes = Uint8List.fromList([1, 2, 3]);
      await expectLater(
        target.writeExact(
          bytes,
          'corrupt',
          onProgress: (_) {
            final staging = directory.listSync().whereType<Directory>().single;
            File(path.join(staging.path, 'capsule.tmp'))
                .writeAsBytesSync([4, 5, 6]);
          },
        ),
        throwsStateError,
      );
      expect(await destination.readAsBytes(), [9, 8, 7]);
      expect((await directory.list().toList()).map((e) => e.path), [
        destination.path,
      ]);
    });

    test('paused progress cannot retain ownership and repeated bytes get fresh IDs', () async {
      final adapter = SecureFileTransportAdapter(target: target);
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([5, 6, 7]));
      final id = adapter.operationIdFor(capsule);
      final pending = _send(adapter, capsule);
      final progress = adapter.watchProgress(id).listen((_) {})..pause();
      expect(
        (await pending.timeout(const Duration(seconds: 2))).operationId,
        id,
      );
      final second = await _send(adapter, capsule);
      expect(second.operationId, isNot(id));
      await adapter.cancel(id);
      expect(await destination.readAsBytes(), capsule.bytes);
      await progress.cancel();
    });

    test(
      'cancelling an already published target never deletes the final file',
      () async {
        await target.writeExact(
          Uint8List.fromList([1, 2, 3]),
          'published',
          onProgress: (_) {},
        );
        await expectLater(
          target.cancelWrite('published'),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        expect(await destination.readAsBytes(), [1, 2, 3]);
        await target.writeExact(
          Uint8List.fromList([4, 5, 6]),
          'next',
          onProgress: (_) {},
        );
        await target.cancelWrite('published');
        expect(await destination.readAsBytes(), [4, 5, 6]);
      },
    );

    test('two adapters sharing a target cannot cancel each other', () async {
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3]));
      final owner = SecureFileTransportAdapter(target: target);
      final other = SecureFileTransportAdapter(target: target);
      final first = _send(owner, capsule);
      await expectLater(_send(other, capsule), throwsStateError);
      expect((await first).accepted, isTrue);
      expect(await destination.readAsBytes(), capsule.bytes);
    });
  }

  void _registerBudgetTests() {
    test(
      'unconfirmed file cleanup is bounded and disables the adapter',
      () async {
        final held = _HeldFileTarget();
        final adapter = SecureFileTransportAdapter(target: held);
        final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3]));
        final id = adapter.operationIdFor(capsule);
        final pending = _send(adapter, capsule);
        final result = expectLater(
          pending,
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        await adapter.cancel(id).timeout(const Duration(seconds: 1));
        await result;
        expect(
          (await adapter.capability()).state,
          SecureCapabilityState.unavailable,
        );
        held.write.complete();
        held.abort.complete();
        await expectLater(_send(adapter, capsule), throwsStateError);
      },
    );

    test(
      'idle timeout reaches file cancellation and preserves the capsule',
      () async {
        final held = _HeldFileTarget();
        final adapter = SecureFileTransportAdapter(target: held);
        final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3]));
        unawaited(
          held.cancelled.future.then((_) {
            held.write.completeError(const SecureTransportCancelledException());
            held.abort.complete();
          }),
        );
        await expectLater(
          adapter.sendExact(
            capsule: capsule,
            selection: _selection,
            totalTimeout: const Duration(seconds: 1),
            idleTimeout: const Duration(milliseconds: 40),
          ),
          throwsA(isA<TimeoutException>()),
        );
        expect(held.cancelled.isCompleted, isTrue);
        expect(capsule.bytes, [1, 2, 3]);
        expect((await adapter.capability()).usable, isTrue);
      },
    );

    test(
      'invalid file operation IDs fail before any filesystem mutation',
      () async {
        await expectLater(
          target.writeExact(Uint8List.fromList([1]), '', onProgress: (_) {}),
          throwsArgumentError,
        );
        expect(await directory.list().toList(), isEmpty);
      },
    );
  }
}

Future<TransportDispatchReceipt> _send(
  SecureFileTransportAdapter adapter,
  OpaqueDeliveryCapsule capsule,
) => adapter.sendExact(
  capsule: capsule,
  selection: _selection,
  totalTimeout: const Duration(seconds: 3),
  idleTimeout: const Duration(seconds: 2),
);

final class _HeldFileTarget implements SecureFileDeliveryTarget {
  final write = Completer<void>();
  final abort = Completer<void>();
  final cancelled = Completer<void>();

  @override
  Future<void> writeExact(
    Uint8List bytes,
    String operationId, {
    required void Function(int) onProgress,
  }) => write.future;

  @override
  Future<void> cancelWrite(String operationId) {
    if (!cancelled.isCompleted) cancelled.complete();
    return abort.future;
  }
}
