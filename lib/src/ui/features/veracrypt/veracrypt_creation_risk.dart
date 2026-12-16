import 'veracrypt_page_dependencies.dart';

class VeraCryptCreateRiskAssessment {
  const VeraCryptCreateRiskAssessment({
    required this.weakPassphrase,
    required this.lowPim,
    required this.highPim,
    required this.runeCount,
    required this.iterations,
  });

  final bool weakPassphrase;
  final bool lowPim;
  final bool highPim;
  final int runeCount;
  final int iterations;

  bool get requiresConfirmation => weakPassphrase || lowPim || highPim;
}

VeraCryptCreateRiskAssessment assessVeraCryptCreateRisk({
  required int credentialUnicodeScalars,
  required int pim,
}) {
  if (credentialUnicodeScalars < 0) {
    throw ArgumentError.value(
      credentialUnicodeScalars,
      'credentialUnicodeScalars',
    );
  }
  if (pim < 0 || pim > ToolboxVeraCryptService.maxPimValue) {
    throw ArgumentError.value(pim, 'pim', 'invalid PIM');
  }
  final pimValue = pim;
  final iterations = ToolboxVeraCryptKdf.pbkdf2Sha512.iterationsForPim(
    pimValue,
  );
  return VeraCryptCreateRiskAssessment(
    // Native input deliberately exposes no character content to Dart. Length
    // is the only safe local signal; confirmation/equality is native-owned.
    weakPassphrase: credentialUnicodeScalars < 20,
    lowPim: pimValue > 0 && iterations < 500000,
    highPim: iterations > 2000000,
    runeCount: credentialUnicodeScalars,
    iterations: iterations,
  );
}

Future<bool> showVeraCryptCreateRiskConfirmation(
  BuildContext context, {
  required int credentialUnicodeScalars,
  required int pim,
}) async {
  final assessment = assessVeraCryptCreateRisk(
    credentialUnicodeScalars: credentialUnicodeScalars,
    pim: pim,
  );
  if (!assessment.requiresConfirmation) {
    return true;
  }
  return await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (dialogContext) => AlertDialog(
          title: Text(
            cryptoToolText(
              dialogContext,
              'toolbox.crypto.veracrypt.create.risk_title',
            ),
          ),
          content: _buildVeraCryptCreateRiskContent(dialogContext, assessment),
          actions: _buildVeraCryptCreateRiskActions(dialogContext),
        ),
      ) ??
      false;
}

Widget _buildVeraCryptCreateRiskContent(
  BuildContext context,
  VeraCryptCreateRiskAssessment assessment,
) {
  return ConstrainedBox(
    constraints: const BoxConstraints(maxWidth: 520),
    child: SingleChildScrollView(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Text(
            cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.create.risk_intro',
            ),
          ),
          if (assessment.weakPassphrase) ...<Widget>[
            const SizedBox(height: 10),
            Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.create.risk_passphrase',
                params: <String, Object?>{'length': assessment.runeCount},
              ),
            ),
          ],
          if (assessment.lowPim) ...<Widget>[
            const SizedBox(height: 10),
            Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.create.risk_low_pim',
                params: <String, Object?>{'iterations': assessment.iterations},
              ),
            ),
          ],
          if (assessment.highPim) ...<Widget>[
            const SizedBox(height: 10),
            Text(
              cryptoToolText(
                context,
                'toolbox.crypto.veracrypt.create.risk_high_pim',
                params: <String, Object?>{'iterations': assessment.iterations},
              ),
            ),
          ],
        ],
      ),
    ),
  );
}

List<Widget> _buildVeraCryptCreateRiskActions(BuildContext context) {
  return <Widget>[
    TextButton(
      key: const ValueKey<String>('crypto_veracrypt_create_risk_edit_button'),
      style: TextButton.styleFrom(minimumSize: const Size(48, 48)),
      onPressed: () => Navigator.of(context).pop(false),
      child: Text(
        cryptoToolText(context, 'toolbox.crypto.veracrypt.create.risk_edit'),
      ),
    ),
    FilledButton(
      key: const ValueKey<String>(
        'crypto_veracrypt_create_risk_continue_button',
      ),
      style: FilledButton.styleFrom(minimumSize: const Size(48, 48)),
      onPressed: () => Navigator.of(context).pop(true),
      child: Text(
        cryptoToolText(
          context,
          'toolbox.crypto.veracrypt.create.risk_continue',
        ),
      ),
    ),
  ];
}

@visibleForTesting
Future<bool> showVeraCryptCreateRiskConfirmationForTesting(
  BuildContext context, {
  required int credentialUnicodeScalars,
  required int pim,
}) {
  return showVeraCryptCreateRiskConfirmation(
    context,
    credentialUnicodeScalars: credentialUnicodeScalars,
    pim: pim,
  );
}
