import 'dart:async';

import 'package:flutter/material.dart';

import '../../../features/secure_communication/communication_artifacts.dart';
import '../../pages/toolbox_crypto_security/toolbox_crypto_security_steganography.dart';
import '../../pages/toolbox_crypto_security/toolbox_crypto_security_text_crypto.dart';
import '../text_steganography/text_steganography_page.dart';

Future<SecureCommunicationArtifact?> openCommunicationTool(
  BuildContext context, {
  required bool steganography,
  SecureCommunicationArtifact? outgoing,
  Duration timeout = const Duration(minutes: 10),
}) async {
  final result = await openCommunicationExchangeTool(
    context,
    steganography: steganography,
    outgoing: outgoing == null
        ? null
        : SecureCommunicationExchangePayload.artifact(outgoing),
    timeout: timeout,
  );
  return result?.kind == SecureCommunicationExchangeKind.artifact
      ? result!.artifact
      : null;
}

Future<SecureCommunicationExchangePayload?> openCommunicationExchangeTool(
  BuildContext context, {
  required bool steganography,
  SecureCommunicationExchangePayload? outgoing,
  Duration timeout = const Duration(minutes: 10),
}) async {
  if (!steganography &&
      outgoing != null &&
      outgoing.kind != SecureCommunicationExchangeKind.artifact) {
    throw ArgumentError(
      'Text crypto handoff currently accepts communication artifacts only.',
    );
  }
  final text = outgoing?.encodeText() ?? '';
  return _openExchangeRoute(
    context,
    timeout: timeout,
    build: (returnPayload) => steganography
        ? buildSteganographyToolPage(
            initialText: text,
            initiallyReveal: outgoing == null,
            onExchangeReturn: returnPayload,
          )
        : buildTextCryptoToolPage(
            initialText: text,
            initiallyDecrypt: outgoing == null,
            onCommunicationReturn: (artifact) => returnPayload(
              SecureCommunicationExchangePayload.artifact(artifact),
            ),
          ),
  );
}

Future<SecureCommunicationExchangePayload?>
openCommunicationTextSteganographyTool(
  BuildContext context, {
  SecureCommunicationPublicIdentity? identity,
  Duration timeout = const Duration(minutes: 10),
}) => _openExchangeRoute(
  context,
  timeout: timeout,
  build: (returnPayload) => TextSteganographyPage(
    initialPublicIdentity: identity,
    initiallyDecode: identity == null,
    onExchangeReturn: returnPayload,
  ),
);

Future<SecureCommunicationExchangePayload?> _openExchangeRoute(
  BuildContext context, {
  required Duration timeout,
  required Widget Function(ValueChanged<SecureCommunicationExchangePayload>)
  build,
}) async {
  if (timeout <= Duration.zero || timeout > const Duration(minutes: 30)) {
    throw ArgumentError.value(timeout, 'timeout');
  }
  final navigator = Navigator.of(context);
  var current = true;
  var expired = false;
  late final MaterialPageRoute<SecureCommunicationExchangePayload> route;
  route = MaterialPageRoute(
    builder: (_) => build((value) {
      if (!current || !navigator.mounted || !route.isCurrent) return;
      current = false;
      navigator.pop(value);
    }),
  );
  final timer = Timer(timeout, () {
    current = false;
    expired = true;
    if (navigator.mounted && route.isActive) navigator.removeRoute(route);
  });
  try {
    final result = await navigator.push(route);
    if (expired) throw CommunicationOperationIssue.handoffExpired;
    return result;
  } finally {
    current = false;
    timer.cancel();
  }
}
