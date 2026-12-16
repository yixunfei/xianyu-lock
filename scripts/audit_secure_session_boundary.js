#!/usr/bin/env node

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const failures = [];

function source(relativePath) {
  const filePath = path.join(root, ...relativePath.split('/'));
  if (!fs.existsSync(filePath)) {
    failures.push(`required source is missing: ${relativePath}`);
    return '';
  }
  return fs.readFileSync(filePath, 'utf8');
}

function requireInvariant(condition, message) {
  if (!condition) failures.push(message);
}

function requireText(content, needle, message) {
  requireInvariant(content.includes(needle), message);
}

function forbidText(content, needle, message) {
  requireInvariant(!content.includes(needle), message);
}

function requireSingleOccurrence(content, needle, message) {
  requireInvariant(content.split(needle).length - 1 === 1, message);
}

function requireOrdered(content, needles, message) {
  let offset = 0;
  for (const needle of needles) {
    const found = content.indexOf(needle, offset);
    if (found < 0) {
      failures.push(`${message}: missing or out of order: ${needle}`);
      return;
    }
    offset = found + needle.length;
  }
}

function section(content, start, end, description) {
  const startIndex = content.indexOf(start);
  const endIndex = content.indexOf(end, startIndex + start.length);
  if (startIndex < 0 || endIndex < 0) {
    failures.push(`${description} section could not be located`);
    return '';
  }
  return content.slice(startIndex, endIndex);
}

const runtime = source('lib/src/services/secure_input/secure_input_runtime.dart');
const policy = source('lib/src/services/secure_input/high_risk_session_policy.dart');
const boundary = source('lib/src/services/secure_input/secure_security_boundary.dart');
const app = source('lib/src/app/cipher_vault_app.dart');
const strategy = source(
  'lib/src/ui/shared/secure_input/flutter_secure_input_strategy.dart',
);
const keyboard = source(
  'lib/src/ui/shared/secure_input/secure_virtual_keyboard.dart',
);
const mask = source('lib/src/ui/shared/secure_input/secure_input_mask.dart');
const secureSecret = source('lib/src/services/toolbox_secure_secret.dart');
const secureSecretCapabilities = source(
  'lib/src/services/toolbox_secure_secret_capabilities.dart',
);
const exitAuthorization = source(
  'lib/src/services/secure_input/sensitive_exit_authorization.dart',
);
const externalOperation = source(
  'lib/src/services/secure_input/controlled_external_operation.dart',
);
const externalNavigation = source(
  'lib/src/services/toolbox_external_navigation_interaction.dart',
);
const asymmetricAuthentication = source(
  'lib/src/features/crypto_tools/infrastructure/asymmetric_key_access_authentication.dart',
);
const catalog = source('lib/l10n/catalog/app_texts.csv');

requireOrdered(
  runtime,
  [
    'if (_modeLatched && _mode != mode)',
    'blockAndInvalidate();',
    "'Changing secure input mode requires a process restart.'",
  ],
  'process-wide secure-input mode must fail closed when changed after latching',
);
for (const token of [
  'cipher_vault.settings.secure_input_mode.flutter,高风险（虚拟键盘）,High-risk (virtual keyboard)',
  'cipher_vault.settings.secure_input_mode.native,标准/辅助（系统输入）,Standard/assistive (system input)',
  '不防护恶意输入法或辅助服务',
]) {
  requireText(catalog, token, `secure-input mode disclosure is missing: ${token}`);
}
for (const token of [
  'static bool get highRiskModeLatched => _modeLatched && _mode.isHighRisk;',
  'static bool _nativeBoundaryRequired = false;',
  'static bool _nativeBoundarySynchronized = false;',
  'static bool _nativeSensitiveSurfaceAllowed = true;',
  'static int requireNativeBoundarySynchronization()',
  '_nativeBoundarySynchronizationEpoch += 1;',
  'return _nativeBoundarySynchronizationEpoch;',
  '_nativeBoundarySynchronized = false;',
  '_nativeSensitiveSurfaceAllowed = false;',
  'static void invalidateActiveSessions()',
  '_router?.invalidateActive();',
]) {
  requireText(runtime, token, `secure-input runtime is missing boundary invariant: ${token}`);
}
forbidText(
  policy,
  'highRiskModeActive',
  'high-risk process identity must not disappear after runtime blocking',
);

for (const token of [
  "const String secureSecurityBoundaryEventMethod = 'securityBoundary';",
  "'configureSecurityBoundary'",
  '_channel.setMethodCallHandler(_handleNativeCall);',
  'value.length != 6',
  "'boundaryKind'",
  "'failureReason'",
  "'nativeCode'",
  'SecureSecurityBoundaryKind { none, soft, hard }',
  'generation < 0',
  'state.generation < _latestGeneration',
  'SecureInputRuntime.updateNativeSecurityBoundary(',
  'SecureInputRuntime.invalidateActiveSessions();',
  'ControlledExternalOperationRegistry.captureSoftBoundaryAllowance()',
  'ControlledExternalOperationRegistry.revokePickers();',
  'pending.stillActive()',
  '_reconcilePendingSoftBoundary',
  'configureSecureSecurityBoundaryMethod',
  '_stateRevision != stateRevision',
  'identical(pending?.state, pendingState)',
  '_failClosed();',
]) {
  requireText(boundary, token, `Dart boundary protocol is missing: ${token}`);
}
requireOrdered(
  boundary,
  [
    '_channel.setMethodCallHandler(_handleNativeCall);',
    '_channel.invokeMethod<Object?>(',
    'final state = _decodeSecureSecurityBoundaryState(response);',
    'if (_stateRevision == revision || state.generation > _latestGeneration)',
    '_apply(state, fromEvent: false);',
  ],
  'Dart must install the event handler before requesting replayable native state',
);
requireOrdered(
  app,
  [
    'SecureInputRuntime.install(',
    'SecureInputRuntime.requireNativeBoundarySynchronization();',
    '_securityBoundaryController.start(',
  ],
  'application startup must fail closed until the native boundary is synchronized',
);
requireOrdered(
  app,
  [
    'final navigator = _navigatorKey.currentState;',
    'navigator.pushAndRemoveUntil<void>(',
    'const CryptoSecurityHubPage()',
    '(_) => false,',
  ],
  'unsafe high-risk boundary events must leave sensitive workspace routes',
);

for (const token of [
  'privacyHardened: true,',
  '?.secureKeyboardPolicy ??',
]) {
  requireText(strategy, token, `high-risk Flutter input is missing: ${token}`);
}
forbidText(
  strategy,
  'onPaste:',
  'the high-risk Flutter strategy must not expose a system-clipboard paste path',
);
for (const token of [
  'return _excludeCharacterFromAccessibility(button);',
  'ExcludeFocus(excluding: true, child: ExcludeSemantics(child: child))',
  '? _excludeCharacterFromAccessibility(spaceButton)',
]) {
  requireText(
    keyboard,
    token,
    `hardened character keys must stay outside focus and semantics: ${token}`,
  );
}
requireText(
  keyboard,
  'if (!widget.privacyHardened)',
  'hardened input must omit cursor movement controls',
);
requireOrdered(
  mask,
  [
    'if (privacyHardened)',
    'return ExcludeSemantics(child: visual);',
  ],
  'hardened mask must not expose length semantics',
);
for (const token of [
  'required this.hasInput',
  'final bool hasInput;',
  'key: ValueKey<bool>(hasInput)',
]) {
  requireText(
    mask,
    token,
    `hardened mask must expose only a non-counting presence state: ${token}`,
  );
}
for (const token of ['scalarLength', 'visibleCursor']) {
  forbidText(
    mask,
    token,
    `hardened mask must not retain exact input metadata: ${token}`,
  );
}

requireText(
  policy,
  'target != TargetPlatform.linux',
  'Linux high-risk protected display must remain explicitly unsupported',
);
for (const token of [
  'static const Duration authorizationLifetime = Duration(seconds: 10);',
  'static final Stopwatch _monotonicClock = Stopwatch()..start();',
  'nowMicros >= _issuedAtMicros',
  'nowMicros < _expiresAtMicros',
]) {
  requireText(
    exitAuthorization,
    token,
    `sensitive-exit authorization is missing its issuance deadline: ${token}`,
  );
}
requireText(
  policy,
  'SecureInputRuntime.nativeSensitiveSurfaceAvailable',
  'high-risk sensitive surfaces must depend on the synchronized native boundary',
);
for (const token of [
  'static final Map<Object, ControlledExternalOperationLease> _tokens',
  'static bool get hasActiveOperations => _tokens.isNotEmpty;',
  'final token = Object();',
  '_tokens[token] = lease;',
  '_tokens.remove(token);',
  'leases.any((lease) => _tokens.containsKey(lease._token))',
]) {
  requireText(
    externalOperation,
    token,
    `controlled external operations must retain independent leases: ${token}`,
  );
}
for (const token of [
  'ToolboxExternalNavigationInteraction? _active;',
  'if (_active != null)',
  'ToolboxExternalNavigationCancellationReason.launchTimedOut',
  'ToolboxExternalNavigationCancellationReason.launchInterrupted',
  '_monitorExternalNavigation(',
  'interaction.whenTerminated.whenComplete(',
]) {
  requireText(
    externalNavigation,
    token,
    `external navigation lifecycle ownership is missing: ${token}`,
  );
}
for (const token of [
  'ToolboxExternalOperationDomain? operationDomain',
  "scope: 'asymmetric-key-auth'",
  'allowsConcurrentOperations: false',
  "purpose: 'system-authentication'",
  'attempt.releaseExternalOperation();',
]) {
  requireText(
    asymmetricAuthentication,
    token,
    `system authentication must own an exclusive external-operation lease: ${token}`,
  );
}
const capabilities = section(
  secureSecretCapabilities,
  'Future<ToolboxSecureSecretCapabilities> capabilities()',
  'static String _safeCryptoOperation(',
  'secure-secret capability probe',
);
requireText(
  capabilities,
  'if (SecureInputRuntime.mode.isHighRisk)',
  'high-risk capability reporting must use the local protected-session probe',
);
requireText(
  capabilities,
  'return probeLocalCapabilitySafely();',
  'high-risk capability reporting must not depend on native editor availability',
);
requireText(
  capabilities,
  "channel.invokeMethod<Object?>('getCapabilities'",
  'standard/assistive capability reporting must retain the platform editor probe',
);
requireText(
  secureSecretCapabilities,
  'ToolboxSecureInputDiagnostic',
  'secure-input failures must preserve a sanitized diagnostic context',
);

const winWindow = source('windows/runner/win32_window.cpp');
const winChannel = source('windows/runner/secure_secret_channel.cpp');
const winHeader = source('windows/runner/secure_secret_channel.h');
const winIntegrity = source('windows/runner/windows_code_integrity.cpp');

for (const token of [
  'WDA_EXCLUDEFROMCAPTURE',
  '::SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE)',
  '::GetWindowDisplayAffinity(window, &affinity)',
  'affinity != WDA_EXCLUDEFROMCAPTURE',
  'SecureDisplayGuard::RegisterWindow(window)',
  'SecureDisplayGuard::VerifyWindow(window_handle_)',
  'HideRegisteredWindows();',
  'WM_ACTIVATEAPP',
  'WM_KILLFOCUS',
  'WM_WTSSESSION_CHANGE',
  'PBT_APMSUSPEND',
  '::WTSRegisterSessionNotification',
  'SecureDisplayGuard::SetSessionNotificationRegistration(',
  'SecurityBoundaryKind::kSoft',
  'SecurityBoundaryKind::kHard',
]) {
  requireText(winWindow, token, `Windows display boundary is missing: ${token}`);
}
requireOrdered(
  winWindow,
  [
    'HWND window = CreateWindow(',
    'SecureDisplayGuard::RegisterWindow(window)',
    'OnCreate()',
  ],
  'Windows main HWND must be protected before Flutter content is created',
);
for (const token of [
  '::GetModuleFileNameW(',
  '::GetFullPathNameW(',
  '::LoadLibraryExW(',
  'LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32',
]) {
  requireText(
    winIntegrity,
    token,
    `Windows trusted core loader is missing: ${token}`,
  );
}
for (const token of [
  '::WinVerifyTrust(',
  'WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT',
  'VerifyPublisherPolicy(',
  'std::memcmp(executable_signer.data(), core_signer.data()',
  'OpenPinnedFile(',
  'OpenPinnedDirectory(',
  'LoadedModuleMatchesFile(',
  'LoadedModuleMatchesFile(module, core_file.get())',
]) {
  requireText(
    winIntegrity,
    token,
    `Windows Authenticode boundary is missing: ${token}`,
  );
}
for (const token of [
  'if (executable_status == AuthenticodeStatus::kUnsigned)',
  'return core_status == AuthenticodeStatus::kUnsigned;',
  'core_status == AuthenticodeStatus::kTrusted',
]) {
  requireText(
    winIntegrity,
    token,
    `Windows signed/unsigned publisher policy is missing: ${token}`,
  );
}
for (const token of [
  'CoreApi().Load()',
  'SecureDisplayGuard::HasSessionNotificationRegistration()',
  '::GetSystemMetrics(SM_REMOTESESSION) != 0',
  'bool CanStartPlatformNativePrompt() const noexcept;',
  '"boundaryKind"',
  '"failureReason"',
  '"nativeCode"',
]) {
  const content = token.endsWith(';') ? winHeader : winChannel;
  requireText(content, token, `Windows high-risk boundary is missing: ${token}`);
}
forbidText(
  winChannel,
  '::LoadLibraryW(L"cipher_vault_crypto_core.dll")',
  'Windows core DLL must not be loaded by a bare file name',
);
requireText(
  winChannel,
  'high_risk_mode_ && !*high_risk_mode_ && CanStartSensitiveAction()',
  'Windows platform-native prompt must be unavailable in high-risk mode',
);

const androidActivity = source(
  'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/MainActivity.kt',
);
const androidBoundary = source(
  'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureSecurityBoundaryState.kt',
);
const androidPlugin = source(
  'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureSecretInputPlugin.kt',
);
const androidPolicy = source(
  'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureMaskInputPolicy.kt',
);
const androidEditor = source(
  'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/SecureMaskEditText.kt',
);
const androidBiometricCrypto = source(
  'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/PasswordVaultBiometricBindingCrypto.kt',
);
const androidBiometricPlugin = source(
  'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/PasswordVaultBiometricBindingPlugin.kt',
);
const androidKeySecurity = source(
  'android/app/src/main/kotlin/app/vocabulary/cipher_vault_toolbox/PasswordVaultKeySecurityLevel.kt',
);

for (const token of [
  'private var highRiskMode: Boolean? = null',
  'configured != requestedHighRiskMode',
  'configurationValid = false',
  'generation += 1',
  'get() = configurationValid && highRiskMode == false',
  'get() = if (configurationValid) highRiskMode else null',
  'get() = !configurationValid || highRiskMode != false',
  'enum class Kind',
  'SOFT("soft")',
  'HARD("hard")',
]) {
  requireText(androidBoundary, token, `Android process boundary is missing: ${token}`);
}
for (const token of [
  'private fun securityLevel(key: SecretKey) = HardwareBiometricPolicy.verifiedLevel(key)',
  'PasswordVaultKeySecurityPolicy.accepts(',
  'requireStrongDeviceBinding',
  'securityLevel(key)',
]) {
  requireText(
    androidBiometricCrypto,
    token,
    `Android actual biometric key verification is missing: ${token}`,
  );
}
for (const token of [
  'crypto.isAcceptedBindingKey(record.keyAlias, requireStrongBinding)',
  'crypto.isAcceptedBindingKey(alias, requireStrongBinding)',
  'crypto.createDecryptionCipher(record, requireStrongBinding)',
  'val requireStrongBinding = strongDeviceBindingRequirement()',
  'result.success(unlockResponse(request.requestId, "unavailable"))',
]) {
  requireText(
    androidBiometricPlugin,
    token,
    `Android biometric record path is missing actual-key verification: ${token}`,
  );
}
requireInvariant(
  /fun accepts\(level: PasswordVaultKeySecurityLevel, requireStrongDeviceBinding: Boolean\): Boolean =\s*level\.isStrongDeviceBinding\s*}/.test(androidKeySecurity),
  'Android key policy must require a hardware binding in every input mode',
);
for (const token of [
  'get() = this == STRONGBOX || this == TEE',
  'factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo',
  'get() = level.isStrongDeviceBinding && required && hardwareEnforced &&',
  '(validitySeconds == -1 || validitySeconds == 0) && biometricOnly && invalidatedOnEnrollment',
  'info.isUserAuthenticationRequirementEnforcedBySecureHardware',
  'info.userAuthenticationType == KeyProperties.AUTH_BIOMETRIC_STRONG',
  'info.isInvalidatedByBiometricEnrollment',
  'return if (policy.accepted) level else PasswordVaultKeySecurityLevel.UNKNOWN',
  'getOrDefault(PasswordVaultKeySecurityLevel.UNKNOWN)',
]) {
  requireText(
    androidKeySecurity,
    token,
    `Android biometric security-level policy is missing: ${token}`,
  );
}
for (const token of [
  'METHOD_PROMPT_CREDENTIAL -> promptCredential(call.arguments, result)',
  'METHOD_PROMPT_PAYLOAD_CREDENTIAL ->',
  'promptCredential(call.arguments, result, allowSystemIme = true)',
  'val promptAllowed = if (allowSystemIme)',
  'boundaryState.allowsSystemImePayloadPrompt',
  'boundaryState.allowsPlatformNativePrompt',
  'if (!promptAllowed)',
  'inputPolicy = if (allowSystemIme)',
  'SecureMaskInputPolicy.systemImePayload',
  'METHOD_CONFIGURE_SECURITY_BOUNDARY',
  'METHOD_SECURITY_BOUNDARY_EVENT',
  'KEY_GENERATION to boundaryState.generation',
  'KEY_SENSITIVE_SURFACE_ALLOWED to (failure == SecureSecurityBoundaryState.Failure.NONE)',
  'KEY_FAILURE_REASON to failure.wireValue',
  'KEY_NATIVE_CODE to null',
]) {
  requireText(androidPlugin, token, `Android secure-secret policy is missing: ${token}`);
}
requireSingleOccurrence(
  androidPlugin,
  'allowSystemIme = true',
  'Android system IME exception must have exactly one payload-only call site',
);
for (const token of [
  'allowsSystemInputConnection = false',
  'exposesAccessibilityEditing = false',
]) {
  requireText(androidPolicy, token, `Android high-risk input policy is missing: ${token}`);
}
for (const token of [
  'if (!inputPolicy.allowsSystemInputConnection)',
  'return null',
  'if (!inputPolicy.exposesAccessibilityEditing)',
  'info.removeAction(AccessibilityNodeInfo.AccessibilityAction.ACTION_SET_TEXT)',
  'importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_NO',
]) {
  requireText(androidEditor, token, `Android IME/accessibility boundary is missing: ${token}`);
}
for (const token of [
  'WindowManager.LayoutParams.FLAG_SECURE',
  'window.setHideOverlayWindows(true)',
  'event.flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED',
  'secureSecretInputPlugin.rejectsAllPartialObscuration()',
]) {
  requireText(androidActivity, token, `Android display/overlay boundary is missing: ${token}`);
}

const iosPlugin = source('ios/Runner/SecureSecretInputPlugin.swift');
const iosScene = source('ios/Runner/SceneDelegate.swift');
const macPlugin = source('macos/Runner/SecureSecretInputPlugin.swift');
const macWindow = source('macos/Runner/MainFlutterWindow.swift');

for (const [name, content] of [
  ['iOS', iosPlugin],
  ['macOS', macPlugin],
]) {
  for (const token of [
    'case "configureSecurityBoundary":',
    'case "promptCredential":',
    'case "promptPayloadCredential":',
    'allowSystemIme: true',
    'allowSystemIme: Bool = false',
    'let requestedHighRiskMode = arguments["highRiskMode"] as? Bool',
    'highRiskMode != requestedHighRiskMode',
    '(highRiskMode == false || allowSystemIme),',
    'boundaryGeneration += 1',
    '"generation": boundaryGeneration',
    '"sensitiveSurfaceAllowed": failure == .none',
    '"failureReason": failure.rawValue',
    '"nativeCode": NSNull()',
    'activeSession?.cancel()',
    'activeReveal?.cancel()',
    'clearOwnedClipboard()',
  ]) {
    requireText(content, token, `${name} security boundary is missing: ${token}`);
  }
  requireSingleOccurrence(
    content,
    'allowSystemIme: true',
    `${name} system IME exception must have exactly one payload-only call site`,
  );
}
for (const token of [
  'UIApplication.willResignActiveNotification',
  'UIApplication.didBecomeActiveNotification',
  'UIScreen.capturedDidChangeNotification',
  'highRiskMode == true && UIScreen.main.isCaptured',
]) {
  requireText(iosPlugin, token, `iOS capture/lifecycle boundary is missing: ${token}`);
}
requireText(
  iosScene,
  'window.rootViewController?.view.accessibilityElementsHidden = true',
  'iOS privacy cover must hide the Flutter semantics tree',
);
for (const token of [
  'window.sharingType = .none',
  'return window.sharingType == .none',
  'guard MacSecureDisplayGuard.protect(self)',
]) {
  requireText(macWindow, token, `macOS main-window capture boundary is missing: ${token}`);
}
for (const token of [
  'NSApplication.didResignActiveNotification',
  'NSWindow.didResignKeyNotification',
  'NSWorkspace.sessionDidResignActiveNotification',
  'NSWorkspace.willSleepNotification',
  'Notification.Name("com.apple.screenIsLocked")',
  'MacSecureDisplayGuard.protect(owner)',
]) {
  requireText(macPlugin, token, `macOS lifecycle/display boundary is missing: ${token}`);
}

const regressionTests = [
  'test/high_risk_session_policy_test.dart',
  'test/secure_security_boundary_test.dart',
  'test/sensitive_clipboard_exit_authorization_test.dart',
  'android/app/src/test/kotlin/app/vocabulary/cipher_vault_toolbox/SecureSecurityBoundaryStateTest.kt',
];
for (const testPath of regressionTests) {
  requireInvariant(source(testPath).length > 0, `security regression test is empty: ${testPath}`);
}

if (failures.length > 0) {
  for (const failure of failures) console.error(`- ${failure}`);
  process.exit(1);
}

console.log(
  'Secure session-boundary audit passed: mode latching, display protection, input privacy, and lifecycle invalidation verified.',
);
