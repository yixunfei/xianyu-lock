import 'package:flutter/material.dart';

import '../features/secure_communication/application/secure_communication_exchange.dart';
import '../ui/features/secure_communication/secure_communication_page.dart';
import '../ui/shared/communication_exchange_return.dart';

/// App-level composition keeps media tools independent of communication UI.
Route<void>? generateCipherVaultRoute(RouteSettings settings) {
  if (settings.name != CommunicationExchangeReturn.routeName) return null;
  final payload = settings.arguments;
  if (payload is! SecureCommunicationExchangePayload) {
    throw ArgumentError('Communication exchange requires a typed payload.');
  }
  return MaterialPageRoute<void>(
    settings: settings,
    builder: (_) => SecureCommunicationPage(initialExchangePayload: payload),
  );
}
