import 'package:flutter/widgets.dart';

import '../../features/password_vault_v1/password_vault_v1_page.dart';

Widget buildPasswordVaultPage({VoidCallback? onManageKeys}) =>
    PasswordVaultV1Page(onManageKeys: onManageKeys);
