import 'package:code_assets/code_assets.dart';
import 'package:flutter_test/flutter_test.dart';

import '../hook/build.dart' show iosDeploymentTarget, sqlCipherCompileFlags;

void main() {
  test('preserves numeric Apple deployment versions for native builds', () {
    expect(iosDeploymentTarget(AppleVersion(13)), '13.0');
    expect(iosDeploymentTarget(AppleVersion(16, minor: 4)), '16.4');
    expect(iosDeploymentTarget(AppleVersion(17, minor: 1, patch: 2)), '17.1.2');
  });

  test('omits default SQLCipher logging and preserves compiler flags', () {
    const flag = '-DSQLCIPHER_OMIT_DEFAULT_LOGGING';
    expect(sqlCipherCompileFlags(null), flag);
    expect(sqlCipherCompileFlags('  '), flag);
    expect(
      sqlCipherCompileFlags('-DSQLITE_SECURE_DELETE=1'),
      '-DSQLITE_SECURE_DELETE=1 $flag',
    );
  });
}
