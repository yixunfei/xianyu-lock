import 'package:flutter/material.dart';

import 'dart:typed_data';

import '../../features/secure_communication/application/secure_communication_exchange.dart';

/// Offers a decoded, typed media payload to the communication module.
final class CommunicationExchangeReturn extends StatefulWidget {
  static const routeName = '/secure-communication/exchange';

  const CommunicationExchangeReturn({
    required this.text,
    required this.enabled,
    this.onReturn,
    super.key,
  }) : bytes = null;

  const CommunicationExchangeReturn.bytes({
    required Uint8List this.bytes,
    required this.enabled,
    this.onReturn,
    super.key,
  }) : text = null;

  final String? text;
  final Uint8List? bytes;
  final bool enabled;
  final ValueChanged<SecureCommunicationExchangePayload>? onReturn;

  @override
  State<CommunicationExchangeReturn> createState() =>
      _CommunicationExchangeReturnState();
}

final class _CommunicationExchangeReturnState
    extends State<CommunicationExchangeReturn> {
  SecureCommunicationExchangePayload? _payload;
  bool _returned = false;

  @override
  void initState() {
    super.initState();
    _decode();
  }

  @override
  void didUpdateWidget(covariant CommunicationExchangeReturn oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.text != widget.text || oldWidget.bytes != widget.bytes) {
      _returned = false;
      _decode();
    }
  }

  void _decode() {
    try {
      _payload = widget.bytes != null
          ? SecureCommunicationExchangeCodec.decode(widget.bytes!)
          : SecureCommunicationExchangeCodec.decodeText(widget.text!);
    } on FormatException {
      _payload = null;
    }
  }

  String _label(BuildContext context) {
    final chinese = Localizations.localeOf(context).languageCode == 'zh';
    return switch (_payload?.kind) {
      SecureCommunicationExchangeKind.contactCard =>
        chinese ? '导入联系人卡片' : 'Import contact card',
      SecureCommunicationExchangeKind.identityRecovery =>
        chinese ? '导入身份恢复包' : 'Import identity recovery',
      SecureCommunicationExchangeKind.publicIdentity =>
        chinese ? '导入公开身份' : 'Import public identity',
      SecureCommunicationExchangeKind.artifact =>
        chinese ? '返回通信模块' : 'Return to communication',
      null => '',
    };
  }

  @override
  Widget build(BuildContext context) {
    final payload = _payload;
    if (payload == null) {
      return const SizedBox.shrink();
    }
    return OutlinedButton.icon(
      key: const ValueKey('communication_exchange_return'),
      icon: const Icon(Icons.reply_outlined),
      label: Text(_label(context)),
      onPressed: widget.enabled && !_returned
          ? () async {
              if (_returned || !mounted) return;
              setState(() => _returned = true);
              final callback = widget.onReturn;
              if (callback != null) {
                callback(payload);
              } else {
                await Navigator.of(context).pushNamed<void>(
                  CommunicationExchangeReturn.routeName,
                  arguments: payload,
                );
                if (mounted) setState(() => _returned = false);
              }
            }
          : null,
    );
  }
}
