import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';

import '../flutter_test_config.dart' as project;

Future<void> testExecutable(FutureOr<void> Function() testMain) =>
    project.testExecutable(() async {
      // Do not initialize a widget binding here: it replaces real HttpClient
      // traffic with mock responses and invalidates this suite's TLS tests.
      await AppI18nCatalog.loadFromAssets(bundle: _CatalogBundle());
      await testMain();
    });

final class _CatalogBundle extends CachingAssetBundle {
  @override
  Future<ByteData> load(String key) async =>
      ByteData.sublistView(await File(key).readAsBytes());
}
