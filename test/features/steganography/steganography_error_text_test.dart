import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_error_text.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_tool_widgets.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets('Steganography error text preserves reviewed exact mappings', (
    tester,
  ) async {
    late BuildContext context;
    await tester.pumpWidget(_contextHost((value) => context = value));

    expect(
      steganographyFriendlyErrorText(
        context,
        const ToolboxSteganographyException('Source media is empty.'),
      ),
      cryptoToolText(
        context,
        'cipher_vault.literal.steganography.source_media_is_empty_f981db',
      ),
    );
    expect(
      steganographyFriendlyErrorText(
        context,
        const ToolboxCryptoException('AES is not available yet.'),
      ),
      cryptoToolText(context, 'cipher_vault.ui.error.algorithm_unavailable'),
    );
  });

  testWidgets('Steganography error text redacts arbitrary provider details', (
    tester,
  ) async {
    late BuildContext context;
    await tester.pumpWidget(_contextHost((value) => context = value));
    const sensitiveDetail = r'C:\vault\secret-token.bin';

    final text = steganographyFriendlyErrorText(
      context,
      Exception(sensitiveDetail),
    );
    expect(
      text,
      cryptoToolText(context, 'toolbox.crypto.error.operation_failed_redacted'),
    );
    expect(text, isNot(contains(sensitiveDetail)));
  });
}

Widget _contextHost(ValueChanged<BuildContext> onContext) {
  return MaterialApp(
    home: Builder(
      builder: (context) {
        onContext(context);
        return const SizedBox.shrink();
      },
    ),
  );
}
