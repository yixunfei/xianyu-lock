import Flutter

enum RunnerSecurityPluginRegistry {
  private static let secureKeyboardSignalPlugin = SecureKeyboardSignalPlugin()

  static func register(
    with registry: FlutterPluginRegistry,
    checkpointStore: PasswordVaultRollbackAnchorStore
  ) {
    PasswordDerivationBiometricPlugin.register(
      with: registry.registrar(forPlugin: "PasswordDerivationBiometricPlugin")
    )
    SecureSecretInputPlugin.register(
      with: registry.registrar(forPlugin: "SecureSecretInputPlugin")
    )
    SecureCommunicationPlatformSecurityPlugin.register(
      with: registry.registrar(
        forPlugin: "SecureCommunicationPlatformSecurityPlugin"
      ),
      checkpointStore: checkpointStore
    )
    PasswordVaultBiometricBindingPlugin.register(
      with: registry.registrar(
        forPlugin: "PasswordVaultBiometricBindingPlugin"
      )
    )
    secureKeyboardSignalPlugin.register(
      binaryMessenger: registry.registrar(
        forPlugin: "SecureKeyboardSignalPlugin"
      ).messenger()
    )
  }
}
