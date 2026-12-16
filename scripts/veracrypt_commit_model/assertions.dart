Never failVerification(String message) => throw StateError(message);

void requireInvariant(bool condition, String message) {
  if (!condition) failVerification(message);
}
