import '../../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

Future<void> showSecureCommunicationGuide(BuildContext context) =>
    showDialog<void>(
      context: context,
      builder: (_) => const SecureCommunicationGuide(),
    );

/// Static documentation owns no runtime handles, listeners or network work.
final class SecureCommunicationGuide extends StatelessWidget {
  const SecureCommunicationGuide({super.key});

  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    return Dialog(
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 780, maxHeight: 760),
        child: Column(
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(24, 16, 8, 8),
              child: Row(
                children: [
                  const Icon(Icons.help_outline),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      i18n.t(
                        'toolbox.crypto.secure_communication.guide.secure_communication_guide',
                      ),
                      style: Theme.of(context).textTheme.titleLarge,
                    ),
                  ),
                  IconButton(
                    key: const ValueKey('communication_guide_close'),
                    tooltip: i18n.t(
                      'toolbox.crypto.secure_communication.guide.close_guide',
                    ),
                    onPressed: () => Navigator.of(context).pop(),
                    icon: const Icon(Icons.close),
                  ),
                ],
              ),
            ),
            const Divider(height: 1),
            Expanded(
              child: ListView.builder(
                padding: const EdgeInsets.all(16),
                itemCount: _guideTopics.length,
                itemBuilder: (context, index) => ExpansionTile(
                  key: ValueKey('communication_guide_topic_$index'),
                  initiallyExpanded: index == 0,
                  title: Text(
                    i18n.t(
                      'toolbox.crypto.secure_communication.guide.topic_${_guideTopics[index]}.title',
                    ),
                  ),
                  childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 20),
                  expandedAlignment: Alignment.centerLeft,
                  children: [
                    SelectableText(
                      i18n.t(
                        'toolbox.crypto.secure_communication.guide.topic_${_guideTopics[index]}.body',
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

const _guideTopics = <String>[
  'navigation',
  'pairing',
  'principles',
  'channels',
  'files',
  'lan',
  'mailbox',
  'direct',
  'rendezvous',
  'ble',
  'carrier',
  'public_cards',
  'attachments',
  'identity_recovery',
  'interruptions',
  'ephemeral_tcp',
];
