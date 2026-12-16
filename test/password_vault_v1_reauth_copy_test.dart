import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);

  test('vault reauthentication text does not imply a record password step', () {
    expect(
      AppI18nCatalog.lookup(
        'zh',
        'toolbox.crypto.password_vault.v1_reauth_title',
      ),
      '验证保险库密码',
    );
    expect(
      AppI18nCatalog.lookup(
        'zh',
        'toolbox.crypto.password_vault.v1_reauth_body',
      ),
      '请输入当前保险库的解锁密码以继续本次敏感操作。此处不是填写记录密码。',
    );
    expect(
      AppI18nCatalog.lookup(
        'zh',
        'toolbox.crypto.password_vault.v1_native_verify',
      ),
      '验证',
    );
    expect(
      AppI18nCatalog.lookup(
        'zh',
        'toolbox.crypto.password_vault.v1_native_confirm',
      ),
      '确认',
    );
  });
}
