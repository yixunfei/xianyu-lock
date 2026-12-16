import 'package:flutter/material.dart';

import '../../../i18n/app_i18n.dart';

enum SecureKeyboardCalibrationReuseChoice { cancel, reuse, recalibrate }

Future<SecureKeyboardCalibrationReuseChoice>
showSecureKeyboardCalibrationReuseDialog(
  BuildContext context, {
  required AppI18n i18n,
}) async {
  return await showDialog<SecureKeyboardCalibrationReuseChoice>(
        context: context,
        barrierDismissible: false,
        builder: (dialogContext) => AlertDialog(
          key: const ValueKey<String>(
            'secure_keyboard_calibration_reuse_dialog',
          ),
          icon: const Icon(Icons.verified_user_outlined),
          title: Text(
            i18n.t(
              'cipher_vault.settings.secure_keyboard.calibration.reuse.title',
            ),
          ),
          content: Text(
            i18n.t(
              'cipher_vault.settings.secure_keyboard.calibration.reuse.body',
            ),
          ),
          actions: <Widget>[
            TextButton(
              key: const ValueKey<String>(
                'secure_keyboard_calibration_reuse_cancel',
              ),
              onPressed: () =>
                  Navigator.of(dialogContext)
                      .pop(SecureKeyboardCalibrationReuseChoice.cancel),
              child: Text(i18n.t('cancel')),
            ),
            TextButton(
              key: const ValueKey<String>(
                'secure_keyboard_calibration_recalibrate',
              ),
              onPressed: () =>
                  Navigator.of(dialogContext)
                      .pop(SecureKeyboardCalibrationReuseChoice.recalibrate),
              child: Text(
                i18n.t(
                  'cipher_vault.settings.secure_keyboard.calibration.reuse.recalibrate',
                ),
              ),
            ),
            FilledButton(
              key: const ValueKey<String>(
                'secure_keyboard_calibration_reuse_accept',
              ),
              onPressed: () =>
                  Navigator.of(dialogContext)
                      .pop(SecureKeyboardCalibrationReuseChoice.reuse),
              child: Text(
                i18n.t(
                  'cipher_vault.settings.secure_keyboard.calibration.reuse.accept',
                ),
              ),
            ),
          ],
        ),
      ) ??
      SecureKeyboardCalibrationReuseChoice.cancel;
}
