import 'package:flutter/material.dart';

import 'src/app/cipher_vault_app.dart';
import 'src/app/cipher_vault_settings_controller.dart';
import 'src/i18n/app_i18n_catalog.dart';
import 'src/services/audio_player_source_helper.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await AudioPlayerSourceHelper.prepareTempStorage();
  await AppI18nCatalog.loadFromAssets();
  final settingsController = CipherVaultSettingsController();
  await settingsController.load();
  runApp(CipherVaultApp(settingsController: settingsController));
}
