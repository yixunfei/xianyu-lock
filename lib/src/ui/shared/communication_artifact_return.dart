import '../../i18n/app_i18n.dart';

import 'package:flutter/material.dart';

import '../../features/secure_communication/communication_artifacts.dart';

/// Only an explicitly selected, complete ciphertext envelope can leave a tool.
final class CommunicationArtifactReturn extends StatefulWidget {
  const CommunicationArtifactReturn({
    required this.text,
    required this.enabled,
    required this.onReturn,
    super.key,
  });
  final String text;
  final bool enabled;
  final ValueChanged<SecureCommunicationArtifact>? onReturn;

  @override
  State<CommunicationArtifactReturn> createState() => _ReturnState();
}

class _ReturnState extends State<CommunicationArtifactReturn> {
  SecureCommunicationArtifact? _artifact;
  bool _returned = false;

  @override
  void initState() {
    super.initState();
    _decode();
  }

  @override
  void didUpdateWidget(covariant CommunicationArtifactReturn oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.text != widget.text) {
      _returned = false;
      _decode();
    }
  }

  void _decode() {
    try {
      _artifact = SecureCommunicationArtifact.decodeText(widget.text);
    } on FormatException {
      _artifact = null;
    }
  }

  @override
  Widget build(BuildContext context) {
    if (widget.onReturn == null || _artifact == null) {
      return const SizedBox.shrink();
    }
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    return OutlinedButton.icon(
      key: const ValueKey('communication_artifact_return'),
      icon: const Icon(Icons.reply_outlined),
      label: Text(i18n.t('toolbox.crypto.secure_communication.exchange.back')),
      onPressed: widget.enabled && !_returned
          ? () {
              if (_returned || !mounted) return;
              setState(() => _returned = true);
              widget.onReturn!(_artifact!);
            }
          : null,
    );
  }
}
