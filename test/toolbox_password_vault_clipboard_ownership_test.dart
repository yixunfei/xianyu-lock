import 'package:cipher_vault_toolbox/src/services/toolbox_secure_clipboard.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const ownedSecret = 'password vault clipboard ownership secret';
  late String? clipboardText;
  late bool denyClipboardReads;
  late int clipboardReadAttempts;
  late List<String> clipboardWrites;
  late ToolboxSecureClipboardClient client;

  setUp(() {
    clipboardText = null;
    denyClipboardReads = false;
    clipboardReadAttempts = 0;
    clipboardWrites = <String>[];
    client = ToolboxSecureClipboardClient(
      ordinaryWriter: (text) async {
        clipboardText = text;
        clipboardWrites.add(text);
      },
      ordinaryReader: () async {
        clipboardReadAttempts += 1;
        if (denyClipboardReads) {
          throw StateError('clipboard read denied');
        }
        return clipboardText;
      },
    );
  });

  tearDown(() => client.dispose());

  test(
    'owned fallback clear preserves later user content when read is denied',
    () async {
      final result = await client.writeOrdinaryOwned(
        text: ownedSecret,
        ttl: const Duration(seconds: 30),
        requestId: client.createRequestId(),
        capabilities:
            const ToolboxSecureClipboardCapabilities.ordinaryFallback(),
      );
      expect(result.status, ToolboxClipboardWriteStatus.writtenOrdinary);
      expect(result.ownership, isNotNull);

      clipboardText = 'user copied unrelated content';
      denyClipboardReads = true;
      await client.clearOwned(result.ownership!);

      expect(clipboardReadAttempts, 1);
      expect(clipboardText, 'user copied unrelated content');
      expect(clipboardWrites, <String>[ownedSecret]);
      expect(clipboardWrites, isNot(contains('')));
    },
  );

  test('owned fallback clear erases only a matching current value', () async {
    final result = await client.writeOrdinaryOwned(
      text: ownedSecret,
      ttl: const Duration(seconds: 30),
      requestId: client.createRequestId(),
      capabilities: const ToolboxSecureClipboardCapabilities.ordinaryFallback(),
    );

    await client.clearOwned(result.ownership!);

    expect(clipboardReadAttempts, 1);
    expect(clipboardText, '');
    expect(clipboardWrites, <String>[ownedSecret, '']);
  });
}
