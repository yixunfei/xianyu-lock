import '../domain/communication_artifact.dart';
import 'communication_lan_ports.dart';
import 'communication_operation_result.dart';

/// Owns one explicit LAN window and at most one unconsumed encrypted artifact.
/// Network receipts never mutate MLS state or imply authenticated peer delivery.
final class CommunicationLanController {
  CommunicationLanController({
    required this.factory,
    required this.revalidate,
    required this.receive,
    required this.isCurrent,
  });
  final CommunicationLanFactory factory;
  final Future<void> Function() revalidate;
  final Future<void> Function(SecureCommunicationArtifact) receive;
  final bool Function() isCurrent;
  CommunicationLanEndpoint? _endpoint;
  SecureCommunicationArtifact? _pending;
  bool _busy = false;
  bool _disposed = false;
  int _generation = 0;
  bool get busy => _busy;
  bool get open => _endpoint != null;
  bool get pending => _pending != null;
  String? get connectionCode => _endpoint?.connectionCode;

  /// Read-only access for the composition root. The controller remains the
  /// owner of the endpoint lifecycle; callers may only bind an adapter to the
  /// currently open window.
  CommunicationLanEndpoint? get endpoint => _endpoint;

  Future<void> start(String address) => _run(() async {
    if (_endpoint != null) throw const CommunicationLanException(13);
    final generation = _generation;
    await _check(generation);
    final endpoint = await factory(address);
    try {
      await _check(generation);
      _endpoint = endpoint;
    } on Object {
      endpoint.close();
      rethrow;
    }
  });

  Future<void> discover() => _run(() async {
    final generation = _generation;
    await _check(generation);
    final endpoint = _requireEndpoint();
    await endpoint.discover();
    await _check(generation);
  });

  Future<void> send(SecureCommunicationArtifact artifact, String peerCode) =>
      _run(() async {
        if (artifact.kind == 'snapshot') {
          throw const CommunicationLanException(4);
        }
        final generation = _generation;
        await _check(generation);
        await _requireEndpoint().sendExact(artifact.encode(), peerCode);
        await _check(generation);
      });

  Future<void> receiveNext() => _run(() async {
    final generation = _generation;
    await _check(generation);
    if (_pending == null) {
      final bytes = _requireEndpoint().take();
      if (bytes == null) throw const CommunicationLanException(14);
      _pending = SecureCommunicationArtifact.decode(bytes);
      if (_pending!.kind == 'snapshot') {
        _pending = null;
        throw const CommunicationLanException(4);
      }
    }
    await _check(generation);
    await receive(_pending!);
    _pending = null;
  });

  CommunicationLanStatus? status({String? peerCode}) {
    if (_disposed || _endpoint == null) return null;
    try {
      return _endpoint!.status(peerCode: peerCode);
    } on Object {
      // A rejected or expired peer offer says nothing about the listener.
      // Close only if an independent local status check fails too.
      if (peerCode == null) {
        stop();
      } else {
        status();
      }
      rethrow;
    }
  }

  void stop() {
    _generation++;
    _endpoint?.close();
    _endpoint = null;
    // Only ciphertext is retained, allowing explicit retry after a failed
    // prompt or native recovery. Leaving the page disposes it below.
  }

  void discardPending() {
    if (_busy) throw const CommunicationLanException(13);
    _pending = null;
  }

  void dispose() {
    _disposed = true;
    stop();
    _pending = null;
  }

  Future<void> _check(int generation) async {
    void check() {
      if (_disposed || !isCurrent() || generation != _generation) {
        throw CommunicationOperationIssue.cancelled;
      }
    }

    check();
    await revalidate();
    check();
  }

  CommunicationLanEndpoint _requireEndpoint() =>
      _endpoint ?? (throw const CommunicationLanException(12));

  Future<void> _run(Future<void> Function() action) async {
    if (_disposed || _busy) throw const CommunicationLanException(13);
    _busy = true;
    try {
      await action();
    } finally {
      _busy = false;
    }
  }
}
