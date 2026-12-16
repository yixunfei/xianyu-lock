import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:convert';
import 'dart:typed_data';

import 'conversation_models.dart';
import 'secure_communication_limits.dart';

enum SecureMessageKind { text, attachmentManifest, artifactManifest, control }

enum SecureRetentionPolicy { persistent, ephemeral, viewOnce }

abstract interface class NativePlaintextSourceHandle {
  int get byteLength;

  void dispose();
}

/// Native-only refinement used by asynchronous native jobs. The raw handle is
/// borrowed for one synchronous FFI call and must never be retained by Dart
/// job state or serialized into application data.
abstract interface class NativeProtectedPlaintextSourceHandle
    implements NativePlaintextSourceHandle {
  CommunicationNativeReference get nativeReference;
}

sealed class SecureDraftPayload {
  const SecureDraftPayload();

  bool get retainsDartPlaintext;

  void dispose();
}

final class NativePlaintextDraftPayload extends SecureDraftPayload {
  NativePlaintextDraftPayload(NativePlaintextSourceHandle source)
    : _source = source {
    if (source.byteLength <= 0 ||
        source.byteLength > SecureCommunicationLimits.maxApplicationBytes) {
      source.dispose();
      throw ArgumentError.value(source.byteLength, 'source.byteLength');
    }
  }

  NativePlaintextSourceHandle? _source;

  NativePlaintextSourceHandle get source =>
      _source ?? (throw StateError('Native plaintext source is disposed.'));

  @override
  bool get retainsDartPlaintext => false;

  @override
  void dispose() {
    final source = _source;
    _source = null;
    source?.dispose();
  }
}

final class DartTextDraftPayload extends SecureDraftPayload {
  DartTextDraftPayload(String text) : text = _validateText(text);

  final String text;

  @override
  bool get retainsDartPlaintext => true;

  @override
  void dispose() {}

  static String _validateText(String value) {
    if (value.isEmpty ||
        utf8.encode(value).length >
            SecureCommunicationLimits.maxApplicationBytes) {
      throw ArgumentError.value(value, 'text');
    }
    return value;
  }
}

final class DartOpaqueDraftPayload extends SecureDraftPayload {
  DartOpaqueDraftPayload(Uint8List bytes) : bytes = _validateAndCopy(bytes);

  final Uint8List bytes;

  @override
  bool get retainsDartPlaintext => true;

  @override
  void dispose() {}

  static Uint8List _validateAndCopy(Uint8List value) {
    if (value.isEmpty ||
        value.length > SecureCommunicationLimits.maxApplicationBytes) {
      throw ArgumentError.value(value, 'payload');
    }
    return Uint8List.fromList(value);
  }
}

final class SecureMessageDraft {
  SecureMessageDraft.native({
    required this.conversationId,
    required this.kind,
    required NativePlaintextSourceHandle source,
    this.retention = SecureRetentionPolicy.persistent,
  }) : payload = NativePlaintextDraftPayload(source);

  SecureMessageDraft.balancedText({
    required this.conversationId,
    required String text,
    this.retention = SecureRetentionPolicy.persistent,
  }) : kind = SecureMessageKind.text,
       payload = DartTextDraftPayload(text);

  factory SecureMessageDraft.balancedOpaque({
    required ConversationId conversationId,
    required SecureMessageKind kind,
    required Uint8List payload,
    SecureRetentionPolicy retention = SecureRetentionPolicy.persistent,
  }) {
    if (kind == SecureMessageKind.text ||
        payload.length > SecureCommunicationLimits.maxApplicationBytes) {
      throw ArgumentError.value(payload, 'payload');
    }
    return SecureMessageDraft._(
      conversationId: conversationId,
      kind: kind,
      payload: DartOpaqueDraftPayload(payload),
      retention: retention,
    );
  }

  const SecureMessageDraft._({
    required this.conversationId,
    required this.kind,
    required this.payload,
    required this.retention,
  });

  final ConversationId conversationId;
  final SecureMessageKind kind;
  final SecureDraftPayload payload;
  final SecureRetentionPolicy retention;

  bool get isText => kind == SecureMessageKind.text;

  bool get retainsDartPlaintext => payload.retainsDartPlaintext;

  bool get usesNativePlaintextSource => payload is NativePlaintextDraftPayload;

  NativePlaintextSourceHandle get nativePlaintextSource {
    final current = payload;
    if (current is! NativePlaintextDraftPayload) {
      throw StateError('Draft does not own a native plaintext source.');
    }
    return current.source;
  }

  void dispose() => payload.dispose();
}

sealed class SecureMessageBody {
  const SecureMessageBody();
}

final class RedactedMessageBody extends SecureMessageBody {
  const RedactedMessageBody();
}

final class TextMessageBody extends SecureMessageBody {
  const TextMessageBody(this.text);

  final String text;
}

final class OpaqueMessageBody extends SecureMessageBody {
  const OpaqueMessageBody({required this.byteLength, required this.handle});

  final int byteLength;
  final Object handle;
}

final class SecureMessageRecord {
  const SecureMessageRecord({
    required this.localId,
    required this.conversationId,
    required this.kind,
    required this.body,
    required this.retention,
    required this.receivedAt,
    required this.authenticated,
  });

  final String localId;
  final ConversationId conversationId;
  final SecureMessageKind kind;
  final SecureMessageBody body;
  final SecureRetentionPolicy retention;
  final DateTime receivedAt;
  final bool authenticated;
}
