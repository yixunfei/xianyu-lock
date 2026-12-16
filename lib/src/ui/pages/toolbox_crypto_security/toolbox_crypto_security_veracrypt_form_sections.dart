import '../../features/veracrypt/veracrypt_page_contracts.dart';
import '../../features/veracrypt/veracrypt_page_dependencies.dart';

Widget buildVeraCryptCreateCapacityFields({
  required BuildContext context,
  required TextEditingController sizeController,
  required VeraCryptCreateSizeUnit sizeUnit,
  required ToolboxVeraCryptCreateFormat format,
  required bool busy,
  bool quickFormatEnabled = true,
  required ValueChanged<VeraCryptCreateSizeUnit> onSizeUnitChanged,
  required ValueChanged<ToolboxVeraCryptCreateFormat> onFormatChanged,
}) {
  return Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: <Widget>[
      Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: <Widget>[
          Expanded(
            child: TextField(
              key: const ValueKey<String>(
                'crypto_veracrypt_create_capacity_field',
              ),
              controller: sizeController,
              enabled: !busy,
              keyboardType: TextInputType.number,
              decoration: InputDecoration(
                labelText: cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.create.capacity',
                ),
                helperText: cryptoToolText(
                  context,
                  'toolbox.crypto.veracrypt.create.capacity_helper',
                ),
                border: const OutlineInputBorder(),
              ),
            ),
          ),
          const SizedBox(width: 10),
          SizedBox(
            width: 112,
            child: DropdownButtonFormField<VeraCryptCreateSizeUnit>(
              key: const ValueKey<String>(
                'crypto_veracrypt_create_capacity_unit',
              ),
              initialValue: sizeUnit,
              decoration: const InputDecoration(border: OutlineInputBorder()),
              items: const <DropdownMenuItem<VeraCryptCreateSizeUnit>>[
                DropdownMenuItem(
                  value: VeraCryptCreateSizeUnit.mib,
                  child: Text('MiB'),
                ),
                DropdownMenuItem(
                  value: VeraCryptCreateSizeUnit.gib,
                  child: Text('GiB'),
                ),
              ],
              onChanged: busy
                  ? null
                  : (value) {
                      if (value != null) {
                        onSizeUnitChanged(value);
                      }
                    },
            ),
          ),
        ],
      ),
      const SizedBox(height: 8),
      SwitchListTile.adaptive(
        key: const ValueKey<String>('crypto_veracrypt_quick_format_switch'),
        contentPadding: EdgeInsets.zero,
        value: format == ToolboxVeraCryptCreateFormat.quick,
        onChanged: busy || !quickFormatEnabled
            ? null
            : (value) => onFormatChanged(
                value
                    ? ToolboxVeraCryptCreateFormat.quick
                    : ToolboxVeraCryptCreateFormat.full,
              ),
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.create.quick_format',
          ),
        ),
        subtitle: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.veracrypt.create.quick_format_warning',
          ),
        ),
      ),
    ],
  );
}

Widget buildVeraCryptHiddenCapacityFields({
  required BuildContext context,
  required TextEditingController sizeController,
  required VeraCryptCreateSizeUnit sizeUnit,
  required bool busy,
  required ValueChanged<VeraCryptCreateSizeUnit> onSizeUnitChanged,
}) {
  return Row(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: <Widget>[
      Expanded(
        child: TextField(
          key: const ValueKey<String>(
            'crypto_veracrypt_hidden_create_capacity_field',
          ),
          controller: sizeController,
          enabled: !busy,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(
            labelText: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.create.hidden_capacity',
            ),
            helperText: cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.create.hidden_capacity_helper',
            ),
            border: const OutlineInputBorder(),
          ),
        ),
      ),
      const SizedBox(width: 10),
      SizedBox(
        width: 112,
        child: DropdownButtonFormField<VeraCryptCreateSizeUnit>(
          key: const ValueKey<String>(
            'crypto_veracrypt_hidden_create_capacity_unit',
          ),
          initialValue: sizeUnit,
          decoration: const InputDecoration(border: OutlineInputBorder()),
          items: const <DropdownMenuItem<VeraCryptCreateSizeUnit>>[
            DropdownMenuItem(
              value: VeraCryptCreateSizeUnit.mib,
              child: Text('MiB'),
            ),
            DropdownMenuItem(
              value: VeraCryptCreateSizeUnit.gib,
              child: Text('GiB'),
            ),
          ],
          onChanged: busy
              ? null
              : (value) {
                  if (value != null) {
                    onSizeUnitChanged(value);
                  }
                },
        ),
      ),
    ],
  );
}

List<Widget> buildVeraCryptAdvancedCredentialFields({
  required BuildContext context,
  required bool forCreate,
  required TextEditingController pimController,
  required bool keyFileBusy,
  required String? keyFileName,
  required VoidCallback onPickKeyFile,
  required VoidCallback onClearKeyFile,
  required bool unlockBusy,
  String keyPrefix = 'crypto_veracrypt',
}) {
  return <Widget>[
    _buildVeraCryptPimField(context, pimController, keyPrefix),
    const SizedBox(height: 10),
    ..._buildVeraCryptKeyFileControls(
      context: context,
      busy: keyFileBusy,
      fileName: keyFileName,
      onPick: onPickKeyFile,
      onClear: onClearKeyFile,
      keyPrefix: keyPrefix,
    ),
  ];
}

Widget _buildVeraCryptPimField(
  BuildContext context,
  TextEditingController controller,
  String keyPrefix,
) {
  return TextField(
    key: ValueKey<String>('${keyPrefix}_pim_field'),
    controller: controller,
    keyboardType: TextInputType.number,
    obscureText: true,
    enableIMEPersonalizedLearning: false,
    autocorrect: false,
    enableSuggestions: false,
    smartDashesType: SmartDashesType.disabled,
    smartQuotesType: SmartQuotesType.disabled,
    maxLength: ToolboxVeraCryptService.maxPimInputCodeUnits,
    decoration: InputDecoration(
      labelText: cryptoToolText(context, 'toolbox.crypto.veracrypt.pim'),
      border: const OutlineInputBorder(),
    ),
  );
}

List<Widget> _buildVeraCryptKeyFileControls({
  required BuildContext context,
  required bool busy,
  required String? fileName,
  required VoidCallback onPick,
  required VoidCallback onClear,
  required String keyPrefix,
}) {
  final theme = Theme.of(context);
  return <Widget>[
    OutlinedButton.icon(
      key: ValueKey<String>('${keyPrefix}_keyfile_button'),
      onPressed: busy ? null : onPick,
      icon: busy
          ? const SizedBox.square(
              dimension: 18,
              child: CircularProgressIndicator(strokeWidth: 2),
            )
          : const Icon(Icons.vpn_key_rounded),
      label: Text(
        cryptoToolText(context, 'toolbox.crypto.veracrypt.pick_keyfile'),
      ),
    ),
    const SizedBox(height: 8),
    OutlinedButton.icon(
      key: ValueKey<String>('${keyPrefix}_keyfile_clear_button'),
      onPressed: fileName == null ? null : onClear,
      icon: const Icon(Icons.key_off_rounded),
      label: Text(
        cryptoToolText(context, 'toolbox.crypto.veracrypt.clear_keyfile'),
      ),
    ),
    const SizedBox(height: 8),
    Text(
      fileName == null
          ? cryptoToolText(context, 'toolbox.crypto.veracrypt.no_keyfile')
          : cryptoToolText(
              context,
              'toolbox.crypto.veracrypt.selected_keyfile',
              params: <String, Object?>{'name': fileName},
            ),
      style: theme.textTheme.bodySmall?.copyWith(height: 1.35),
    ),
  ];
}
