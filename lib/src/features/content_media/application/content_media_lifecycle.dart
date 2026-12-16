final class ContentMediaAudioPreviewOwnershipGuard {
  Object? _owner;
  int _generation = 0;

  int adopt(Object owner) {
    _generation += 1;
    _owner = owner;
    return _generation;
  }

  bool owns(Object owner, int generation) {
    return identical(_owner, owner) && generation == _generation;
  }

  bool release(Object owner, int generation) {
    if (!owns(owner, generation)) {
      return false;
    }
    _owner = null;
    _generation += 1;
    return true;
  }

  void invalidate() {
    _owner = null;
    _generation += 1;
  }
}
