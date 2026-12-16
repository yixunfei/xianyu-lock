import 'package:flutter/material.dart';

import '../../pages/toolbox_tool_shell.dart';
import '../../shared/crypto_tool_widgets.dart';

@visibleForTesting
Widget buildOtpToolPageForTesting({WidgetBuilder? authenticatorBuilder}) =>
    OtpToolPage(
      authenticatorBuilder:
          authenticatorBuilder ?? (_) => const SizedBox.shrink(),
    );

/// Hosts only the native-handle Authenticator workspace.
///
/// The former Dart text calculator was intentionally removed: a non-persistent
/// seed is still a recoverable Dart `String`, and generated OTP text would
/// still enter the Dart heap and Flutter rendering pipeline.
class OtpToolPage extends StatelessWidget {
  const OtpToolPage({required this.authenticatorBuilder, super.key});

  final WidgetBuilder authenticatorBuilder;

  @override
  Widget build(BuildContext context) {
    return CipherVaultToolPage(
      title: cryptoToolText(context, 'toolbox.crypto.otp.title'),
      subtitle: cryptoToolText(context, 'toolbox.crypto.otp.auth_locked_body'),
      child: authenticatorBuilder(context),
    );
  }
}
