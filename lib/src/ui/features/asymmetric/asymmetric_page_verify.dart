import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageVerify<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<void> asymmetricVerifyMessage() async {
    setState(clearAsymmetricResult);
    final operationEpoch = asymmetricOperationEpoch.begin();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    asymmetricActiveAsymmetricAdmission = cancellationToken;
    try {
      final messageText = asymmetricMessageController.text;
      final publicKeyText = asymmetricPublicKeyController.text;
      final signatureText = asymmetricSignatureController.text;
      final messageUtf8Limit = widget.messageUtf8Limit;
      final testingWorker = widget.verifyWorkerForTesting;
      final admissionHooks = widget.admissionHooksForTesting;
      final expectedMessageBytes =
          ToolboxCryptoService.validateAsymmetricTextResource(
            messageText,
            maximumBytes: messageUtf8Limit,
          );
      ToolboxCryptoService.validateAsymmetricJsonResource(
        publicKeyText,
        maximumCharacters: widget.jsonCharacterLimit,
      );
      ToolboxCryptoService.validateAsymmetricJsonResource(
        signatureText,
        maximumCharacters: widget.jsonCharacterLimit,
      );
      setState(() {
        asymmetricBusy = true;
        asymmetricError = null;
        asymmetricStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.verifying',
        );
      });
      final result = await asymmetricAdmissionController.schedule(
        spec: buildAsymmetricWorkSpec(
          operationId: nextAsymmetricAdmissionOperationId('verify'),
          messageBytes: expectedMessageBytes,
          jsonCharacters: publicKeyText.length + signatureText.length,
        ),
        cancellationToken: cancellationToken,
        body: () async {
          Uint8List? encodedMessage;
          AsymmetricVerifyRequest? request;
          try {
            encodedMessage = utf8.encode(messageText);
            admissionHooks?.onInputEncoded?.call();
            if (encodedMessage.length != expectedMessageBytes ||
                encodedMessage.length > messageUtf8Limit) {
              throw const ToolboxCryptoException('Input text is too large.');
            }
            request = AsymmetricVerifyRequest(
              bytes: encodedMessage,
              publicKeyText: publicKeyText,
              signatureText: signatureText,
            );
            encodedMessage = null;
            admissionHooks?.onRequestConstructed?.call();
            if (testingWorker == null) {
              return await compute(runAsymmetricVerify, request);
            }
            return await testingWorker(
              bytes: request.bytes,
              publicKeyText: request.publicKeyText,
              signatureText: request.signatureText,
            );
          } finally {
            wipeCryptoBytes(encodedMessage);
            wipeCryptoBytes(request?.bytes);
          }
        },
      );
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        asymmetricVerifyStatusKey = result.isValid
            ? (result.algorithm == ToolboxCryptoAsymmetricAlgorithm.mlDsa65
                  ? 'toolbox.crypto.asymmetric.verify_match_ml_dsa'
                  : 'toolbox.crypto.asymmetric.verify_match')
            : 'toolbox.crypto.asymmetric.verify_mismatch';
        asymmetricStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.verify_done',
          params: <String, Object?>{'fingerprint': result.publicKeyFingerprint},
        );
        asymmetricBusy = false;
      });
    } catch (error) {
      asymmetricSetError(
        'toolbox.crypto.asymmetric.verify_failed',
        error,
        operationEpoch: operationEpoch,
      );
    } finally {
      if (identical(asymmetricActiveAsymmetricAdmission, cancellationToken)) {
        asymmetricActiveAsymmetricAdmission = null;
      }
    }
  }
}
