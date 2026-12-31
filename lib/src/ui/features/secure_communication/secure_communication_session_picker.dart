import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

final class SecureCommunicationSessionPicker extends StatelessWidget {
  const SecureCommunicationSessionPicker({
    required this.keys,
    required this.selected,
    required this.enabled,
    required this.onSelected,
    this.onAdd,
    super.key,
  });
  final List<String> keys;
  final String? selected;
  final bool enabled;
  final ValueChanged<String> onSelected;
  final VoidCallback? onAdd;

  @override
  Widget build(BuildContext context) => Column(
    children: [
      const SizedBox(height: 12),
      InputDecorator(
        isEmpty: selected == null,
        decoration: InputDecoration(
          labelText: AppI18n(Localizations.localeOf(context).languageCode).t(
            'toolbox.crypto.secure_communication.session_picker.conversation',
          ),
        ),
        child: DropdownButtonHideUnderline(
          child: DropdownButton<String>(
            isExpanded: true,
            isDense: true,
            value: selected,
            items: [
              for (var index = 0; index < keys.length; index++)
                DropdownMenuItem(
                  value: keys[index],
                  child: Text(
                    _label(context, index, keys[index]),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                ),
            ],
            onChanged: enabled
                ? (key) {
                    if (key != null) onSelected(key);
                  }
                : null,
          ),
        ),
      ),
      if (onAdd != null)
        Align(
          alignment: AlignmentDirectional.centerEnd,
          child: TextButton.icon(
            key: const ValueKey('communication_add_contact'),
            onPressed: enabled ? onAdd : null,
            icon: const Icon(Icons.person_add_alt_1_outlined),
            label: Text(
              AppI18n(Localizations.localeOf(context).languageCode).t(
                'toolbox.crypto.secure_communication.session_picker.add_contact',
              ),
            ),
          ),
        ),
    ],
  );

  String _label(BuildContext context, int index, String key) {
    final identity = key.length <= 8 ? key : key.substring(0, 8);
    return AppI18n(Localizations.localeOf(context).languageCode).t(
      'toolbox.crypto.secure_communication.session_picker.conversation_value1_conversation_code_value2',
      params: {'value1': index + 1, 'value2': identity},
    );
  }
}
