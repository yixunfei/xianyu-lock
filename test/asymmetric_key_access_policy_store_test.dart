import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_access_policy_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  _registerAsymmetricAccessPolicySafeWriteTests();
  _registerAsymmetricAccessPolicyTargetLinkTest();
}

void _registerAsymmetricAccessPolicySafeWriteTests() {
  group('asymmetric key access policy store', () {
    test('candidate bytes are verified after non-truncating commit', () async {
      final fixture = await _PolicyStoreFixture.create();
      addTearDown(fixture.dispose);

      await fixture.store.markOnboardingComplete();

      expect(await fixture.store.isOnboardingComplete(), isTrue);
      final policy = File(fixture.policyPath);
      expect(jsonDecode(await policy.readAsString()), <String, Object?>{
        'version': 1,
        'onboardingComplete': true,
      });
    });

    test('concurrent marker writes are serialized and idempotent', () async {
      final fixture = await _PolicyStoreFixture.create();
      addTearDown(fixture.dispose);

      await Future.wait<void>(<Future<void>>[
        fixture.store.markOnboardingComplete(),
        fixture.store.markOnboardingComplete(),
        fixture.store.markOnboardingComplete(),
      ]);

      expect(await fixture.store.isOnboardingComplete(), isTrue);
      expect(await _pendingLeaves(fixture.policyDirectory), isEmpty);
    });

    test('an occupied pending leaf is never truncated or replaced', () async {
      const token = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
      final fixture = await _PolicyStoreFixture.create(pendingToken: token);
      addTearDown(fixture.dispose);
      final occupied = File('${fixture.policyPath}.$token.pending');
      final original = List<int>.generate(257, (index) => (index * 17) & 0xff);
      await occupied.create(recursive: true);
      await occupied.writeAsBytes(original, flush: true);

      await expectLater(
        fixture.store.markOnboardingComplete(),
        throwsA(isA<ToolboxAsymmetricKeyAccessPolicyException>()),
      );

      expect(await occupied.readAsBytes(), original);
      expect(await File(fixture.policyPath).exists(), isFalse);
    });

    test('pending symlink exchange cannot truncate its victim', () async {
      final victimBytes = List<int>.generate(
        513,
        (index) => (index * 29 + 3) & 0xff,
      );
      final fixture = await _PolicyStoreFixture.create(
        beforePendingOpen: (pending) async {
          final victim = File(
            path.join(pending.parent.path, 'policy-symlink-victim.bin'),
          );
          await pending.delete();
          await Link(pending.path).create(victim.path);
        },
      );
      addTearDown(fixture.dispose);
      final victim = File(
        path.join(fixture.policyDirectory.path, 'policy-symlink-victim.bin'),
      );
      await victim.create(recursive: true);
      await victim.writeAsBytes(victimBytes, flush: true);
      if (!await _supportsLinks(fixture.policyDirectory, victim)) {
        return;
      }

      await expectLater(
        fixture.store.markOnboardingComplete(),
        throwsA(isA<ToolboxAsymmetricKeyAccessPolicyException>()),
      );

      expect(await victim.readAsBytes(), victimBytes);
      expect(await File(fixture.policyPath).exists(), isFalse);
      expect(await _pendingLeaves(fixture.policyDirectory), isEmpty);
    });
  });
}

void _registerAsymmetricAccessPolicyTargetLinkTest() {
  group('asymmetric key access policy store', () {
    test(
      'an existing target symlink is rejected without touching victim',
      () async {
        final fixture = await _PolicyStoreFixture.create();
        addTearDown(fixture.dispose);
        final victim = File(path.join(fixture.root.path, 'target-victim.bin'));
        const victimBytes = <int>[91, 92, 93, 94, 95];
        await victim.writeAsBytes(victimBytes, flush: true);
        if (!await _supportsLinks(fixture.policyDirectory, victim)) {
          return;
        }
        await fixture.policyDirectory.create(recursive: true);
        await Link(fixture.policyPath).create(victim.path);

        await expectLater(
          fixture.store.markOnboardingComplete(),
          throwsA(isA<ToolboxAsymmetricKeyAccessPolicyException>()),
        );

        expect(await victim.readAsBytes(), victimBytes);
        expect(
          await FileSystemEntity.type(fixture.policyPath, followLinks: false),
          FileSystemEntityType.link,
        );
      },
    );
  });
}

final class _PolicyStoreFixture {
  _PolicyStoreFixture._({required this.root, required this.store});

  static Future<_PolicyStoreFixture> create({
    String? pendingToken,
    Future<void> Function(File pending)? beforePendingOpen,
  }) async {
    final root = await Directory.systemTemp.createTemp(
      'cipher-vault-key-access-policy-',
    );
    return _PolicyStoreFixture._(
      root: root,
      store: FileToolboxAsymmetricKeyAccessPolicyStore(
        directoryProvider: () async => root,
        pendingTokenForTesting: pendingToken == null
            ? null
            : () => pendingToken,
        beforePendingOpenForTesting: beforePendingOpen,
      ),
    );
  }

  final Directory root;
  final FileToolboxAsymmetricKeyAccessPolicyStore store;

  Directory get policyDirectory =>
      Directory(path.join(root.path, 'asymmetric_keys'));

  String get policyPath =>
      path.join(policyDirectory.path, 'access_policy_v1.json');

  Future<void> dispose() async {
    if (await root.exists()) {
      await root.delete(recursive: true);
    }
  }
}

Future<bool> _supportsLinks(Directory directory, File victim) async {
  await directory.create(recursive: true);
  final probe = Link(path.join(directory.path, 'link-capability-probe'));
  try {
    await probe.create(victim.path);
    await probe.delete();
    return true;
  } on FileSystemException {
    return false;
  }
}

Future<List<FileSystemEntity>> _pendingLeaves(Directory directory) async {
  if (!await directory.exists()) {
    return const <FileSystemEntity>[];
  }
  return directory
      .list(followLinks: false)
      .where((entity) => entity.path.endsWith('.pending'))
      .toList();
}
