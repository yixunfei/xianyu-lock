import 'package:flutter/widgets.dart';

import '../../../services/toolbox_password_vault_models.dart';
import '../../shared/crypto_tool_widgets.dart';

const passwordVaultV1DisplayNameMaxLength =
    ToolboxPasswordVaultPolicy.maxVaultNameLength;

String? validatePasswordVaultV1DisplayName(
  BuildContext context,
  String? value,
) {
  final normalized = value?.trim() ?? '';
  if (normalized.isEmpty) {
    return cryptoToolText(
      context,
      'toolbox.crypto.password_vault.v1_name_required',
    );
  }
  if (normalized.runes.length > passwordVaultV1DisplayNameMaxLength) {
    return cryptoToolText(
      context,
      'toolbox.crypto.password_vault.v1_name_too_long',
      params: <String, Object?>{'count': passwordVaultV1DisplayNameMaxLength},
    );
  }
  return null;
}
