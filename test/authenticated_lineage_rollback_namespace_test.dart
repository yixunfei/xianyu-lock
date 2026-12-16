import 'dart:convert';

import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_rollback_anchor.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const channel = MethodChannel(
    'app.vocabulary.cipher_vault_toolbox/rollback_namespace_test',
  );
  final records = <String, Uint8List>{};

  setUp(() {
    records.clear();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, (call) async {
          final arguments = (call.arguments! as Map<Object?, Object?>)
              .cast<String, Object?>();
          final storageKey = arguments['storageKey']! as String;
          if (call.method == 'read') {
            return records[storageKey];
          }
          if (call.method != 'compareAndWrite') {
            throw MissingPluginException(call.method);
          }
          final expectedPresent = arguments['expectedPresent']! as bool;
          final expected = arguments['expectedBytes'] as Uint8List?;
          final current = records[storageKey];
          if (expectedPresent != (current != null) ||
              (expectedPresent && !_bytesEqual(expected!, current!))) {
            return 'conflict';
          }
          records[storageKey] = Uint8List.fromList(
            arguments['valueBytes']! as Uint8List,
          );
          return 'written';
        });
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  });

  test(
    'Password Vault and Authenticator use independent records and magic',
    () async {
      final identity = _identity();
      final passwordVault = ToolboxPasswordVaultRollbackAnchorService(
        channel: channel,
      );
      final authenticator = ToolboxPasswordVaultRollbackAnchorService(
        channel: channel,
        namespace: ToolboxRollbackAnchorNamespace.authenticator,
      );

      final vaultResult = await passwordVault.checkAndAdvance(identity);
      final authenticatorResult = await authenticator.checkAndAdvance(identity);

      expect(vaultResult.anchorAdvanced, isTrue);
      expect(authenticatorResult.anchorAdvanced, isTrue);
      expect(records, hasLength(2));
      final magics = records.values
          .map((value) => ascii.decode(value.sublist(0, 8)))
          .toSet();
      expect(magics, <String>{'CVTAR001', 'CVTAA001'});
    },
  );
}

ToolboxPasswordVaultRollbackAnchorIdentity _identity() =>
    ToolboxPasswordVaultRollbackAnchorIdentity(
      formatVersion: 1,
      vaultId: 'AQEBAQEBAQEBAQEBAQEBAQ',
      viewId: 'AgICAgICAgICAgICAgICAg',
      generation: 1,
      credentialGeneration: 1,
      length: 800,
      commitIdHex: '11' * 32,
      parentCommitIdHex: null,
      partitionRootHex: '22' * 32,
    );

bool _bytesEqual(Uint8List left, Uint8List right) {
  if (left.length != right.length) {
    return false;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index += 1) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}
