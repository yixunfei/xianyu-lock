import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageSign<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<void> asymmetricSignMessage() async {
    setState(clearAsymmetricResult);
    final operationEpoch = asymmetricOperationEpoch.begin();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    asymmetricActiveAsymmetricAdmission = cancellationToken;
    try {
      final messageText = asymmetricMessageController.text;
      final messageUtf8Limit = widget.messageUtf8Limit;
      final testingWorker = widget.signWorkerForTesting;
      final privateKeyHandle = asymmetricPrivateKeyHandle;
      if (testingWorker == null && privateKeyHandle == null) {
        throw const ToolboxCryptoException('Load a managed private key first.');
      }
      final admissionHooks = widget.admissionHooksForTesting;
      final expectedMessageBytes =
          ToolboxCryptoService.validateAsymmetricTextResource(
            messageText,
            maximumBytes: messageUtf8Limit,
          );
      _setAsymmetricSigningBusy();
      final result = await asymmetricAdmissionController.schedule(
        spec: buildAsymmetricWorkSpec(
          operationId: nextAsymmetricAdmissionOperationId('sign'),
          messageBytes: expectedMessageBytes,
          jsonCharacters: 0,
        ),
        cancellationToken: cancellationToken,
        body: () async {
          Uint8List? encodedMessage;
          try {
            encodedMessage = utf8.encode(messageText);
            admissionHooks?.onInputEncoded?.call();
            if (encodedMessage.length != expectedMessageBytes ||
                encodedMessage.length > messageUtf8Limit) {
              throw const ToolboxCryptoException('Input text is too large.');
            }
            admissionHooks?.onRequestConstructed?.call();
            if (testingWorker == null) {
              return asymmetricCryptoService.signBytesWithNativeKey(
                bytes: encodedMessage,
                key: privateKeyHandle!,
              );
            }
            return await testingWorker(bytes: encodedMessage);
          } finally {
            wipeCryptoBytes(encodedMessage);
          }
        },
      );
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        asymmetricSignatureController.text = result.signatureText;
        asymmetricStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.sign_success',
          params: <String, Object?>{
            'fingerprint': result.publicKeyFingerprint.substring(0, 16),
          },
        );
        asymmetricBusy = false;
      });
    } catch (error) {
      asymmetricSetError(
        'toolbox.crypto.asymmetric.sign_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(asymmetricActiveAsymmetricAdmission, cancellationToken)) {
        asymmetricActiveAsymmetricAdmission = null;
      }
    }
  }

  void _setAsymmetricSigningBusy() {
    setState(() {
      asymmetricBusy = true;
      asymmetricError = null;
      asymmetricVerifyStatusKey = null;
      asymmetricStatusMessage = cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.signing',
      );
    });
  }
}
