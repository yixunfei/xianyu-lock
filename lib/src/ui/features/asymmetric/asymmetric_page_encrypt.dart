import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageEncrypt<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<void> asymmetricEncryptSmallText() async {
    setState(clearAsymmetricResult);
    final operationEpoch = asymmetricOperationEpoch.begin();
    final cancellationToken = ToolboxSecurityWorkCancellationToken();
    asymmetricActiveAsymmetricAdmission = cancellationToken;
    try {
      final plainText = asymmetricMessageController.text;
      final publicKeyText = asymmetricPublicKeyController.text;
      final testingWorker = widget.encryptWorkerForTesting;
      final admissionHooks = widget.admissionHooksForTesting;
      ToolboxCryptoService.validateAsymmetricJsonResource(
        publicKeyText,
        maximumCharacters: widget.jsonCharacterLimit,
      );
      final keyAlgorithm = testingWorker == null
          ? asymmetricCryptoService.inspectAsymmetricKeyAlgorithm(publicKeyText)
          : asymmetricAlgorithm;
      final expectedPlainBytes =
          ToolboxCryptoService.validateAsymmetricEncryptionPlainTextResource(
            plainText,
            algorithm: keyAlgorithm,
            maximumBytes: widget.messageUtf8Limit,
          );
      final publicEncryptionLimit = widget.messageUtf8Limit;
      setState(() {
        asymmetricBusy = true;
        asymmetricError = null;
        asymmetricPlainOutput = null;
        asymmetricStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.encrypting',
        );
      });
      final result = await asymmetricAdmissionController.schedule(
        spec: buildAsymmetricWorkSpec(
          operationId: nextAsymmetricAdmissionOperationId('encrypt'),
          messageBytes: expectedPlainBytes,
          jsonCharacters: publicKeyText.length,
        ),
        cancellationToken: cancellationToken,
        body: () async {
          Uint8List? encodedPlain;
          AsymmetricEncryptRequest? request;
          try {
            encodedPlain = utf8.encode(plainText);
            admissionHooks?.onInputEncoded?.call();
            if (encodedPlain.length != expectedPlainBytes ||
                encodedPlain.length > publicEncryptionLimit) {
              throw const ToolboxCryptoException('Input text is too large.');
            }
            request = AsymmetricEncryptRequest(
              plainBytes: encodedPlain,
              publicKeyText: publicKeyText,
            );
            encodedPlain = null;
            admissionHooks?.onRequestConstructed?.call();
            if (testingWorker == null) {
              return await compute(runAsymmetricEncrypt, request);
            }
            return await testingWorker(
              plainBytes: request.plainBytes,
              publicKeyText: request.publicKeyText,
            );
          } finally {
            wipeCryptoBytes(encodedPlain);
            wipeCryptoBytes(request?.plainBytes);
          }
        },
      );
      if (!asymmetricIsOperationCurrent(operationEpoch)) {
        return;
      }
      setState(() {
        asymmetricCipherController.text = result.cipherText;
        asymmetricStatusMessage = cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.encrypt_success',
          params: <String, Object?>{'size': result.cipherBytes},
        );
        asymmetricBusy = false;
      });
    } catch (error) {
      asymmetricSetError(
        'toolbox.crypto.asymmetric.encrypt_failed',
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
