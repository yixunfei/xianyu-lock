import 'text_steganography_ports.dart';
import 'text_steganography_session.dart';
import '../domain/text_steganography_models.dart';

final class TextSteganographyKeyUnavailableException implements Exception {
  const TextSteganographyKeyUnavailableException();
}

final class TextSteganographyKeyAcquisitionCancelledException
    implements Exception {
  const TextSteganographyKeyAcquisitionCancelledException();
}

/// Owns the protected key-to-session transition and deferred session cleanup.
final class TextSteganographySessionOwner {
  TextSteganographySessionOwner(this._keyProvider, this._sessionFactory);

  final TextSteganographyKeyProvider _keyProvider;
  final TextSteganographySessionFactory _sessionFactory;

  TextSteganographySession? _session;
  TextSteganographyProfileId? _profile;
  bool _closeRequested = false;

  Future<TextSteganographySession> acquire({
    required TextSteganographyProfileId profile,
    required void Function() verifyCurrent,
  }) async {
    final existing = _session;
    if (existing != null) {
      if (_profile != profile) {
        throw StateError('Text-steganography session profile mismatch.');
      }
      return existing;
    }
    final key = await _keyProvider.acquireKey(profile);
    TextSteganographySession? created;
    try {
      if (key == null || key.length != 32) {
        throw const TextSteganographyKeyUnavailableException();
      }
      verifyCurrent();
      created = _sessionFactory.create(key, profile);
      verifyCurrent();
      _session = created;
      _profile = profile;
      created = null;
      _closeRequested = false;
      return _session!;
    } finally {
      created?.dispose();
      key?.dispose();
    }
  }

  void requestClose() {
    _closeRequested = true;
  }

  void closeIfIdle({required bool operationActive}) {
    if (!operationActive) {
      close();
    }
  }

  void closeIfRequested() {
    if (_closeRequested) {
      close();
    }
  }

  void close() {
    final session = _session;
    _session = null;
    _profile = null;
    _closeRequested = false;
    try {
      session?.dispose();
    } on Object {
      // Lifecycle cleanup remains idempotent and cannot expose key material.
    }
  }
}
