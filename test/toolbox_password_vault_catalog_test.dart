import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_models.dart';
import 'package:flutter_test/flutter_test.dart';

late Directory directory;
late ToolboxPasswordVaultCatalogStore catalog;

void main() {
  _registerPasswordVaultCatalogPersistenceTests();
  _registerPasswordVaultCatalogValidationTests();
  _registerPasswordVaultCatalogRegistrationTests();
  _registerPasswordVaultCatalogReconciliationTests();
}

void _registerPasswordVaultCatalogPersistenceTests() {
  setUp(() async {
    directory = await Directory.systemTemp.createTemp('vault-catalog-test-');
    catalog = ToolboxPasswordVaultCatalogStore(
      directoryProvider: () async => directory,
    );
  });

  tearDown(() async {
    await directory.delete(recursive: true);
  });

  test('persists bounded display metadata by stable vault id', () async {
    final created = await catalog.create(
      vaultId: _vaultIdA,
      containerVaultId: _containerIdA,
      displayName: '  Personal   vault  ',
      passwordHint: ' local hint ',
    );

    expect(created.displayName, 'Personal vault');
    expect(created.containerVaultId, _containerIdA);
    expect(created.passwordHint, 'local hint');

    final reopened = ToolboxPasswordVaultCatalogStore(
      directoryProvider: () async => directory,
    );
    final entries = await reopened.readEntries();
    expect(entries.keys, <String>[_vaultIdA]);
    expect(entries[_vaultIdA]?.displayName, 'Personal vault');
    expect(entries[_vaultIdA]?.containerVaultId, _containerIdA);
    expect(entries[_vaultIdA]?.passwordHint, 'local hint');
  });
}

void _registerPasswordVaultCatalogValidationTests() {
  test(
    'rejects normalized duplicate names without changing the catalog',
    () async {
      await catalog.create(
        vaultId: _vaultIdA,
        containerVaultId: _containerIdA,
        displayName: 'Work Vault',
        passwordHint: '',
      );

      await expectLater(
        catalog.create(
          vaultId: _vaultIdB,
          containerVaultId: _containerIdB,
          displayName: '  work   vault ',
          passwordHint: '',
        ),
        throwsA(
          isA<ToolboxPasswordVaultException>().having(
            (error) => error.message,
            'message',
            'Vault name already exists.',
          ),
        ),
      );

      expect((await catalog.readEntries()).keys, <String>[_vaultIdA]);
    },
  );

  test(
    'serializes concurrent mutations and supports local rename and removal',
    () async {
      await Future.wait(<Future<void>>[
        for (final item in <(String, String, String)>[
          (_vaultIdA, _containerIdA, 'Alpha'),
          (_vaultIdB, _containerIdB, 'Beta'),
          (_vaultIdC, _containerIdC, 'Gamma'),
        ])
          catalog
              .create(
                vaultId: item.$1,
                containerVaultId: item.$2,
                displayName: item.$3,
                passwordHint: '',
              )
              .then((_) {}),
      ]);
      await catalog.update(
        vaultId: _vaultIdB,
        displayName: 'Renamed locally',
        passwordHint: 'new hint',
      );
      await catalog.remove(_vaultIdA);

      final entries = await catalog.readEntries();
      expect(entries.keys.toSet(), <String>{_vaultIdB, _vaultIdC});
      expect(entries[_vaultIdB]?.displayName, 'Renamed locally');
      expect(entries[_vaultIdB]?.passwordHint, 'new hint');
    },
  );

  test('rejects a duplicate authenticated container identity', () async {
    await catalog.create(
      vaultId: _vaultIdA,
      containerVaultId: _containerIdA,
      displayName: 'Original container',
      passwordHint: '',
    );

    await expectLater(
      catalog.create(
        vaultId: _vaultIdB,
        containerVaultId: _containerIdA,
        displayName: 'Duplicate container',
        passwordHint: '',
      ),
      throwsA(
        isA<ToolboxPasswordVaultException>().having(
          (error) => error.message,
          'message',
          'Vault container identity already exists.',
        ),
      ),
    );
    expect((await catalog.readEntries()).keys, <String>[_vaultIdA]);
  });
}

void _registerPasswordVaultCatalogRegistrationTests() {
  test(
    'authenticated registration disambiguates historical duplicate names',
    () async {
      await catalog.create(
        vaultId: _vaultIdA,
        containerVaultId: _containerIdA,
        displayName: 'Legacy name',
        passwordHint: '',
      );
      final registration = await catalog.registerIfAbsent(
        vaultId: _vaultIdB,
        containerVaultId: _containerIdB,
        preferredDisplayName: 'Legacy name',
        passwordHint: 'hint',
      );

      expect(registration.created, isTrue);
      expect(
        registration.entry.displayName,
        contains(_vaultIdB.substring(0, 8)),
      );
      expect(registration.entry.displayName, isNot('Legacy name'));
      expect((await catalog.readEntries()).length, 2);
    },
  );
}

void _registerPasswordVaultCatalogReconciliationTests() {
  test(
    'reconciliation removes only metadata without a present container',
    () async {
      await catalog.create(
        vaultId: _vaultIdA,
        containerVaultId: _containerIdA,
        displayName: 'Present',
        passwordHint: '',
      );
      await catalog.create(
        vaultId: _vaultIdB,
        containerVaultId: _containerIdB,
        displayName: 'Interrupted creation',
        passwordHint: '',
      );

      await catalog.retainVaultIds(<String>{_vaultIdA});

      expect((await catalog.readEntries()).keys, <String>[_vaultIdA]);
    },
  );

  test('incomplete reconciliation never removes catalog metadata', () async {
    await catalog.create(
      vaultId: _vaultIdA,
      containerVaultId: _containerIdA,
      displayName: 'Possibly recoverable',
      passwordHint: '',
    );
    await catalog.create(
      vaultId: _vaultIdB,
      containerVaultId: _containerIdB,
      displayName: 'Observed',
      passwordHint: '',
    );

    final result = await catalog.reconcileVaultIds(
      observedVaultIds: <String>{_vaultIdB},
      observationComplete: false,
    );

    expect(result.observationComplete, isFalse);
    expect(result.metadataChanged, isFalse);
    expect(result.removedVaultIds, isEmpty);
    expect((await catalog.readEntries()).keys.toSet(), <String>{
      _vaultIdA,
      _vaultIdB,
    });
  });

  test('separate store instances serialize conflicting writes', () async {
    final second = ToolboxPasswordVaultCatalogStore(
      directoryProvider: () async => directory,
    );
    final results = await Future.wait<Object>(<Future<Object>>[
      catalog
          .create(
            vaultId: _vaultIdA,
            containerVaultId: _containerIdA,
            displayName: 'Shared name',
            passwordHint: '',
          )
          .then<Object>((value) => value)
          .catchError((Object error) => error),
      second
          .create(
            vaultId: _vaultIdB,
            containerVaultId: _containerIdB,
            displayName: ' shared   name ',
            passwordHint: '',
          )
          .then<Object>((value) => value)
          .catchError((Object error) => error),
    ]);

    expect(results.whereType<ToolboxPasswordVaultCatalogEntry>(), hasLength(1));
    expect(results.whereType<ToolboxPasswordVaultException>(), hasLength(1));
    expect((await catalog.readEntries()).length, 1);
  });
}

const _vaultIdA = 'AAAAAAAAAAAAAAAAAAAAAA';
const _vaultIdB = 'BBBBBBBBBBBBBBBBBBBBBB';
const _vaultIdC = 'CCCCCCCCCCCCCCCCCCCCCC';
const _containerIdA = 'DDDDDDDDDDDDDDDDDDDDDD';
const _containerIdB = 'EEEEEEEEEEEEEEEEEEEEEE';
const _containerIdC = 'FFFFFFFFFFFFFFFFFFFFFF';
