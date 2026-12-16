/// A non-serializable borrow. Validate the owning wrapper on every access,
/// including references obtained before a lock or disposal.
@pragma('vm:isolate-unsendable')
final class CommunicationNativeReference {
  const CommunicationNativeReference(this._read);
  final int Function() _read;

  int get handleForNativePlatformUse {
    final value = _read();
    if (value <= 0) throw StateError('Native reference is closed.');
    return value;
  }
}
