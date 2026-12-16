import 'package:flutter/material.dart';

import '../../pages/toolbox_tool_shell.dart';
import '../password_generator/password_derivation_panel.dart';
import 'fingerprint_mapping_controls.dart';

final class FingerprintMappingPage extends StatelessWidget {
  const FingerprintMappingPage({super.key});

  @override
  Widget build(BuildContext context) => CipherVaultToolPage(
    title: mappingText(context, 'title'),
    subtitle: mappingText(context, 'subtitle'),
    child: const PasswordDerivationPanel(fingerprintMapping: true),
  );
}
