enum ToolboxPasswordVaultStrength { standard, enhanced, extreme }

/// Non-secret bounds shared by catalog and settings surfaces.
class ToolboxPasswordVaultPolicy {
  const ToolboxPasswordVaultPolicy._();

  static const int maxShortTextLength = 512;
  static const int maxVaultNameLength = 96;
}

class ToolboxPasswordVaultException implements Exception {
  const ToolboxPasswordVaultException(this.message);

  final String message;

  @override
  String toString() => message;
}
