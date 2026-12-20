import '../../../core/encoding/plaintext_utf8.dart';

import 'dart:math' as math;

import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageDecrypt<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<void> asymmetricDecryptSmallText() async {
    setState(clearAsymmetricResult);
    final operationEpoch = asymmetricOperationEpoch.begin();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    asymmetricActiveAsymmetricAdmission = cancellationToken;
    Uint8List? bytes;
    try {
      final cipherText = asymmetricCipherController.text;
      final testingWorker = widget.decryptWorkerForTesting;
      final privateKeyHandle = asymmetricPrivateKeyHandle;
      if (testingWorker == null && privateKeyHandle == null) {
        throw const ToolboxCryptoException('Load a managed private key first.');
      }
      final admissionHooks = widget.admissionHooksForTesting;
      ToolboxCryptoService.validateAsymmetricJsonResource(
        cipherText,
        maximumCharacters: widget.jsonCharacterLimit,
      );
      if (testingWorker == null) {
        asymmetricCryptoService.inspectAsymmetricCipherAlgorithm(cipherText);
      }
      final maximumPlainBytes = math.min(
        widget.messageUtf8Limit,
        ToolboxCryptoService.maxAsymmetricTextUtf8Bytes,
      );
      _setAsymmetricDecryptBusy();
      final completedBytes = await asymmetricAdmissionController.schedule(
        spec: buildAsymmetricWorkSpec(
          operationId: nextAsymmetricAdmissionOperationId('decrypt'),
          messageBytes: 0,
          jsonCharacters: cipherText.length,
        ),
        cancellationToken: cancellationToken,
        body: () {
          admissionHooks?.onRequestConstructed?.call();
          return testingWorker == null
              ? Future<Uint8List>.sync(
                  () => asymmetricCryptoService.decryptBytesWithNativeKey(
                    cipherText: cipherText,
                    key: privateKeyHandle!,
                  ),
                )
              : testingWorker(cipherText: cipherText);
        },
        disposeCancelledResult: wipeCryptoBytes,
      );
      bytes = completedBytes;
      if (completedBytes.isEmpty || completedBytes.length > maximumPlainBytes) {
        throw const ToolboxCryptoException('Decrypted text is invalid.');
      }
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      // This UI mode encrypts text, not arbitrary bytes. Reject malformed
      // UTF-8 instead of silently replacing attacker-controlled bytes with
      // U+FFFD and presenting a different plaintext to the user.
      final plainOutput = decodePlaintextUtf8(completedBytes);
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        asymmetricPlainOutput = plainOutput;
        asymmetricStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.decrypt_success',
        );
        asymmetricBusy = false;
      });
    } catch (error) {
      asymmetricSetError(
        'toolbox.crypto.asymmetric.decrypt_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      wipeCryptoBytes(bytes);
      if (identical(asymmetricActiveAsymmetricAdmission, cancellationToken)) {
        asymmetricActiveAsymmetricAdmission = null;
      }
    }
  }

  void _setAsymmetricDecryptBusy() {
    setState(() {
      asymmetricBusy = true;
      asymmetricError = null;
      asymmetricPlainOutput = null;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.decrypting',
      );
    });
  }
}
