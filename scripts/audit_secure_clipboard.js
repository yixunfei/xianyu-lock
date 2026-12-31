#!/usr/bin/env node

'use strict';

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const androidPath = path.join(
  root,
  'android',
  'app',
  'src',
  'main',
  'kotlin',
  'app',
  'vocabulary',
  'cipher_vault_toolbox',
  'MainActivity.kt',
);
const iosPath = path.join(root, 'ios', 'Runner', 'AppDelegate.swift');
const dartServicePath = path.join(
  root,
  'lib',
  'src',
  'services',
  'toolbox_secure_clipboard.dart',
);
const dartServiceModuleDirectory = path.join(
  root,
  'lib',
  'src',
  'services',
  'secure_clipboard',
);
const dartSharedPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'pages',
  'toolbox_crypto_security',
  'toolbox_crypto_security_shared.dart',
);
const dartCoordinatorPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'shared',
  'sensitive_clipboard_coordinator.dart',
);
const sensitiveExitAuthorizationPath = path.join(
  root,
  'lib',
  'src',
  'services',
  'secure_input',
  'sensitive_exit_authorization.dart',
);
const passwordGeneratorUiPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'password_generator',
  'password_generator_page.dart',
);
const otpUiPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'otp',
  'otp_tool_page.dart',
);
const passwordVaultV1RecordsPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'password_vault_v1',
  'password_vault_v1_page_records.dart',
);
const secureSecretServicePath = path.join(
  root,
  'lib',
  'src',
  'services',
  'toolbox_secure_secret.dart',
);
const secureSecretActionOperationsPath = path.join(
  root,
  'lib',
  'src',
  'services',
  'toolbox_secure_secret_action_operations.dart',
);
const androidSecureSecretPluginPath = path.join(
  root,
  'android',
  'app',
  'src',
  'main',
  'kotlin',
  'app',
  'vocabulary',
  'cipher_vault_toolbox',
  'SecureSecretInputPlugin.kt',
);
const androidSecureSecretClipboardPath = path.join(
  path.dirname(androidSecureSecretPluginPath),
  'SecureSecretClipboard.kt',
);
const iosSecureSecretPluginPath = path.join(
  root,
  'ios',
  'Runner',
  'SecureSecretInputPlugin.swift',
);
const macosSecureSecretPluginPath = path.join(
  root,
  'macos',
  'Runner',
  'SecureSecretInputPlugin.swift',
);
const windowsSecureSecretPath = path.join(
  root,
  'windows',
  'runner',
  'secure_secret_channel.cpp',
);
const linuxSecureSecretPath = path.join(
  root,
  'linux',
  'runner',
  'secure_secret_channel.cc',
);
const authenticatorV1UiPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'authenticator_v1',
  'authenticator_v1_page.dart',
);
const contentMediaUiDirectory = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'content_media',
);
const contentMediaDamageShareUiPath = path.join(
  contentMediaUiDirectory,
  'content_media_page_damage_share.dart',
);
const contentMediaOutputUiPath = path.join(
  contentMediaUiDirectory,
  'content_media_page_output.dart',
);
const shamirClipboardUiPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'shamir',
  'shamir_page_clipboard.dart',
);
const textCryptoClipboardUiPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'text_crypto',
  'text_crypto_page_clipboard.dart',
);
const asymmetricClipboardUiPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'asymmetric',
  'asymmetric_page_clipboard.dart',
);
const hashCheckClipboardUiPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'hash_check',
  'hash_check_page_clipboard.dart',
);
const hmacClipboardUiPath = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'hmac',
  'hmac_page_clipboard.dart',
);
const steganographyUiDirectory = path.join(
  root,
  'lib',
  'src',
  'ui',
  'features',
  'steganography',
);
const steganographyLocalManagementPath = path.join(
  steganographyUiDirectory,
  'steganography_page_local_management.dart',
);
const steganographyPublicSharePath = path.join(
  steganographyUiDirectory,
  'steganography_page_public_share.dart',
);
const steganographyOutputPersistencePath = path.join(
  steganographyUiDirectory,
  'steganography_page_output_persistence.dart',
);
const toolboxUiDirectory = path.dirname(dartSharedPath);
const clipboardServiceTestPath = path.join(
  root,
  'test',
  'toolbox_secure_clipboard_service_test.dart',
);
const clipboardDialogTestPath = path.join(
  root,
  'test',
  'toolbox_secure_clipboard_dialog_test.dart',
);
const clipboardOwnershipTestPath = path.join(
  root,
  'test',
  'toolbox_password_vault_clipboard_ownership_test.dart',
);
const catalogPath = path.join(root, 'lib', 'l10n', 'catalog', 'app_texts.csv');

function fail(message) {
  throw new Error(`Secure clipboard audit failed: ${message}`);
}

function readRequired(filePath) {
  if (!fs.existsSync(filePath)) {
    fail(`required file is missing: ${path.relative(root, filePath)}`);
  }
  return fs.readFileSync(filePath, 'utf8').replace(/\r\n/g, '\n');
}

function requireText(content, needle, message) {
  if (!content.includes(needle)) {
    fail(message);
  }
}

function forbidText(content, needle, message) {
  if (content.includes(needle)) {
    fail(message);
  }
}

function requireRegex(content, pattern, message) {
  if (!pattern.test(content)) {
    fail(message);
  }
}

function forbidRegex(content, pattern, message) {
  if (pattern.test(content)) {
    fail(message);
  }
}

function section(content, startMarker, endMarker, description) {
  const start = content.indexOf(startMarker);
  const end = content.indexOf(endMarker, start + startMarker.length);
  if (start < 0 || end <= start) {
    fail(`${description} scope could not be located`);
  }
  return content.slice(start, end);
}

function requireOrdered(content, needles, message) {
  let cursor = -1;
  for (const needle of needles) {
    const next = content.indexOf(needle, cursor + 1);
    if (next < 0 || next <= cursor) {
      fail(`${message}: missing or out-of-order token ${JSON.stringify(needle)}`);
    }
    cursor = next;
  }
}

function countMatches(content, pattern) {
  return [...content.matchAll(pattern)].length;
}

const android = readRequired(androidPath);
const ios = readRequired(iosPath);
const dartService = readRequired(dartServicePath);
const dartServiceImplementation = [
  dartService,
  readRequired(path.join(dartServiceModuleDirectory, 'secure_clipboard_models.dart')),
  readRequired(path.join(dartServiceModuleDirectory, 'secure_clipboard_protocol_codec.dart')),
  readRequired(path.join(dartServiceModuleDirectory, 'secure_clipboard_resource_policy.dart')),
  readRequired(path.join(dartServiceModuleDirectory, 'secure_clipboard_fallback_proof.dart')),
].join('\n');
const dartShared = readRequired(dartSharedPath);
const dartCoordinator = readRequired(dartCoordinatorPath);
const sensitiveExitAuthorization = readRequired(
  sensitiveExitAuthorizationPath,
);
const secureSecretService = [
  readRequired(secureSecretServicePath),
  readRequired(secureSecretActionOperationsPath),
].join('\n');
const passwordVaultV1Ui = readRequired(passwordVaultV1RecordsPath);
const androidSecureSecretPlugin = readRequired(androidSecureSecretPluginPath);
const androidSecureSecretClipboard = readRequired(androidSecureSecretClipboardPath);
const iosSecureSecretPlugin = readRequired(iosSecureSecretPluginPath);
const macosSecureSecretPlugin = readRequired(macosSecureSecretPluginPath);
const windowsSecureSecret = readRequired(windowsSecureSecretPath);
const linuxSecureSecret = readRequired(linuxSecureSecretPath);
const clipboardServiceTest = readRequired(clipboardServiceTestPath);
const clipboardDialogTest = readRequired(clipboardDialogTestPath);
const clipboardOwnershipTest = readRequired(clipboardOwnershipTestPath);
const catalog = readRequired(catalogPath);
const channelName =
  'app.vocabulary.cipher_vault_toolbox/secure_clipboard';
const androidClipboardRegion = section(
  android,
  'private fun validateCapabilitiesRequest(',
  'private fun protectViewTreeFromObscuredTouches(',
  'Android secure clipboard implementation',
);

for (const [platform, content] of [
  ['Android', android],
  ['iOS', ios],
]) {
  requireText(
    content,
    channelName,
    `${platform} must register the canonical secure clipboard channel`,
  );
  for (const method of [
    'getCapabilities',
    'copySensitive',
    'copyOrdinaryOwned',
    'clearOwned',
  ]) {
    requireText(
      content,
      `"${method}"`,
      `${platform} is missing structured clipboard method ${method}`,
    );
  }
  for (const field of [
    'protocolVersion',
    'sensitiveWriteAvailable',
    'ordinaryOwnedWriteAvailable',
    'maximumTtlSeconds',
    'maximumUtf8Bytes',
    'requestId',
    'text',
    'ttlSeconds',
    'status',
    'ownershipId',
    'cleanupScheduled',
  ]) {
    requireText(
      content,
      `"${field}"`,
      `${platform} is missing structured clipboard field ${field}`,
    );
  }
  for (const status of [
    'writtenWithPlatformHints',
    'writtenOrdinary',
    'knownNotWritten',
    'indeterminate',
    'cleared',
    'ownershipMismatch',
  ]) {
    requireText(
      content,
      `"${status}"`,
      `${platform} is missing structured clipboard status ${status}`,
    );
  }
}

forbidRegex(
  android,
  /["']copy["']\s*->/,
  'Android must not retain the legacy boolean copy method',
);
forbidRegex(
  ios,
  /case\s+["']copy["']\s*:/,
  'iOS must not retain the legacy boolean copy method',
);

requireRegex(
  android,
  /CLIPBOARD_PROTOCOL_VERSION\s*=\s*1\b/,
  'Android must pin clipboard protocolVersion to 1',
);
requireRegex(
  android,
  /MAXIMUM_CLIPBOARD_TTL_SECONDS\s*=\s*600\b/,
  'Android must pin the clipboard TTL maximum to 600 seconds',
);
requireRegex(
  android,
  /MAXIMUM_CLIPBOARD_UTF8_BYTES\s*=\s*262_144\b/,
  'Android must pin the clipboard payload maximum to 262144 UTF-8 bytes',
);
requireRegex(
  android,
  /MINIMUM_CLIPBOARD_REQUEST_ID_LENGTH\s*=\s*16\b/,
  'Android must reject request IDs shorter than 16 ASCII characters',
);
requireRegex(
  android,
  /MAXIMUM_CLIPBOARD_REQUEST_ID_LENGTH\s*=\s*128\b/,
  'Android must reject request IDs longer than 128 ASCII characters',
);
requireText(
  android,
  'map.keys == CAPABILITIES_ARGUMENT_KEYS',
  'Android capability requests must reject missing and additional keys',
);
requireText(
  android,
  'map.keys != COPY_ARGUMENT_KEYS',
  'Android copy requests must reject missing and additional keys',
);
requireText(
  android,
  'map.keys != CLEAR_ARGUMENT_KEYS',
  'Android clear requests must reject missing and additional keys',
);
requireText(
  android,
  'ttlSeconds !in 1..MAXIMUM_CLIPBOARD_TTL_SECONDS',
  'Android must reject TTL values outside 1 through 600',
);
forbidText(
  androidClipboardRegion,
  'coerceIn(',
  'Android must reject invalid clipboard TTLs rather than clamp them',
);
requireText(
  android,
  'text.length > MAXIMUM_CLIPBOARD_UTF8_BYTES',
  'Android must preflight oversized strings before UTF-8 encoding',
);
requireText(
  android,
  'utf8Length > MAXIMUM_CLIPBOARD_UTF8_BYTES',
  'Android must enforce the actual UTF-8 payload limit',
);

const androidCopy = section(
  android,
  'private fun handleClipboardCopy(',
  'private fun parseClipboardCopyRequest(',
  'Android clipboard copy',
);
requireOrdered(
  androidCopy,
  [
    'Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU',
    'clipboard.setPrimaryClip(clip)',
    'scheduleOwnedClipboardClear(',
  ],
  'Android sensitive availability must be rejected before write and cleanup scheduled only after write',
);
requireText(
  androidCopy,
  'status = STATUS_INDETERMINATE',
  'Android setPrimaryClip exceptions must have an indeterminate outcome',
);
requireText(
  androidCopy,
  'scheduleIndeterminateClipboardQuarantine(',
  'Android setPrimaryClip exceptions must retain an ownership-bound quarantine',
);
requireText(
  androidCopy,
  'cleanupScheduled = cleanupScheduled',
  'Android indeterminate copy results must report quarantine ownership',
);
requireText(
  androidCopy,
  'status = STATUS_KNOWN_NOT_WRITTEN',
  'Android pre-write failures must have a known-not-written outcome',
);
requireText(
  android,
  'Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU',
  'Android sensitive capability must require API 33 or newer',
);
requireText(
  android,
  'Build.VERSION.SDK_INT >= Build.VERSION_CODES.N',
  'Android owned ordinary writes must require description extras support',
);
requireText(
  android,
  'putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)',
  'Android sensitive writes must set EXTRA_IS_SENSITIVE',
);
requireText(
  android,
  'putString(CLIPBOARD_OWNERSHIP_EXTRA, ownershipId)',
  'Android must place its random ownership ID in ClipDescription extras',
);
requireText(
  android,
  'clipboardOwnershipLabel(ownershipId)',
  'Android must bind its random ownership ID into the ClipDescription label',
);
requireRegex(
  android,
  /CLIPBOARD_OWNERSHIP_BYTES\s*=\s*32\b/,
  'Android ownership IDs must contain 256 random bits',
);
requireText(
  android,
  'clipboardSecureRandom.nextBytes(randomBytes)',
  'Android ownership IDs must be generated with SecureRandom',
);
requireText(
  android,
  'encodedText.fill(0)',
  'Android UTF-8 preflight bytes must be cleared after measurement',
);
requireText(
  android,
  'Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING',
  'Android ownership IDs must use an unambiguous URL-safe encoding',
);

for (const forbidden of [
  'MessageDigest',
  'sha256(',
  '.getItemAt(',
  '.coerceToText(',
]) {
  forbidText(
    androidClipboardRegion,
    forbidden,
    `Android clipboard ownership must not inspect or hash clipboard text (${forbidden})`,
  );
}
forbidRegex(
  androidClipboardRegion,
  /clipboard\.primaryClip(?!Description)/,
  'Android clipboard cleanup must not read primaryClip items',
);
requireText(
  android,
  'val description = clipboard.primaryClipDescription ?: return null',
  'Android cleanup must compare only ClipDescription ownership metadata',
);
const androidOwnershipCheck = section(
  android,
  'private fun clipboardDescriptionHasOwnership(',
  'private fun clearPrimaryClipboardWithoutReading(',
  'Android ownership check',
);
for (const token of [
  'description.label?.toString()',
  'description.extras?.getString(CLIPBOARD_OWNERSHIP_EXTRA)',
  'return labelMatches && extraMatches',
]) {
  requireText(
    androidOwnershipCheck,
    token,
    `Android ownership check is missing ${token}`,
  );
}
const androidTimer = section(
  android,
  'private fun scheduleOwnedClipboardClear(',
  'private fun clipboardDescriptionHasOwnership(',
  'Android owned-cleanup timer',
);
requireOrdered(android, [
  'override fun onWindowFocusChanged(',
  'pendingClipboardExpiry?.due(SystemClock.elapsedRealtime()) == true',
  'pendingClipboardCleanup?.run()',
], 'Android must reconsider expired ownership on focus recovery');
requireOrdered(androidTimer, [
  'generation != clipboardCleanupGeneration',
  'expiry.nextDelay(SystemClock.elapsedRealtime(), hasWindowFocus())',
  'val owned = clipboardDescriptionHasOwnership(clipboard, ownershipId)',
  'if (owned == true) clearPrimaryClipboardWithoutReading(clipboard)',
], 'Android retries must check current ownership and never clear an unknown clip');
requireText(
  androidTimer,
  'clipboardDescriptionHasOwnership(clipboard, ownershipId)',
  'Android timer must revalidate description ownership before clearing',
);
requireText(
  androidTimer,
  'ttlSeconds * 1000L',
  'Android timer must use the already-validated TTL verbatim',
);
forbidRegex(
  androidTimer,
  /getItemAt|coerceToText|primaryClip(?!Description)|sha256|MessageDigest/,
  'Android timer must not read or hash clipboard items',
);
if (
  countMatches(
    android,
    /private\s+var\s+pendingClipboardCleanup\s*:\s*Runnable\?/g,
  ) !== 1
) {
  fail('Android must retain exactly one pending clipboard-cleanup Runnable slot');
}
if (
  countMatches(
    android,
    /private\s+var\s+clipboardCleanupGeneration\s*=\s*0L/g,
  ) !== 1
) {
  fail('Android must retain exactly one clipboard-cleanup generation counter');
}
requireOrdered(
  android,
  [
    'Build.VERSION.SDK_INT >= Build.VERSION_CODES.P',
    'clipboard.clearPrimaryClip()',
  ],
  'Android API 28 and newer must clear via clearPrimaryClip',
);
requireText(
  android,
  'METHOD_COPY_ORDINARY_OWNED ->',
  'Android ordinary writes must have an explicit method branch',
);
requireText(
  android,
  'sensitive = false',
  'Android ordinary writes must not reuse the implicit sensitive request default',
);
const androidWriteResult = section(
  android,
  'private fun clipboardWriteResult(',
  'private fun clipboardClearResult(',
  'Android clipboard write result',
);
for (const field of [
  'RESULT_PROTOCOL_VERSION',
  'RESULT_STATUS',
  'RESULT_OWNERSHIP_ID',
  'RESULT_CLEANUP_SCHEDULED',
]) {
  requireText(
    androidWriteResult,
    field,
    `Android write result is missing ${field}`,
  );
}
const androidClearResult = section(
  android,
  'private fun clipboardClearResult(',
  'private fun protectViewTreeFromObscuredTouches(',
  'Android clipboard clear result',
);
for (const field of [
  'RESULT_PROTOCOL_VERSION',
  'RESULT_STATUS',
  'RESULT_OWNERSHIP_ID',
]) {
  requireText(
    androidClearResult,
    field,
    `Android clear result is missing ${field}`,
  );
}
forbidText(
  androidClearResult,
  'RESULT_CLEANUP_SCHEDULED',
  'Android clear results must use the dedicated clear schema',
);

requireRegex(
  ios,
  /secureClipboardProtocolVersion\s*=\s*1\b/,
  'iOS must pin clipboard protocolVersion to 1',
);
requireRegex(
  ios,
  /maximumClipboardTtlSeconds\s*=\s*600\b/,
  'iOS must pin the clipboard TTL maximum to 600 seconds',
);
requireRegex(
  ios,
  /maximumClipboardUtf8Bytes\s*=\s*10_485_760\b/,
  'iOS must pin the clipboard payload maximum to 10485760 UTF-8 bytes',
);
requireRegex(
  ios,
  /minimumClipboardRequestIdLength\s*=\s*16\b/,
  'iOS must reject request IDs shorter than 16 ASCII characters',
);
requireRegex(
  ios,
  /maximumClipboardRequestIdLength\s*=\s*128\b/,
  'iOS must reject request IDs longer than 128 ASCII characters',
);
for (const token of [
  'bytes.count >= minimumClipboardRequestIdLength',
  'bytes.count <= maximumClipboardRequestIdLength',
  'bytes.allSatisfy { byte in',
  'byte >= 0x30 && byte <= 0x39',
  'byte >= 0x41 && byte <= 0x5A',
  'byte >= 0x61 && byte <= 0x7A',
  'byte == 0x2D',
  'byte == 0x5F',
]) {
  requireText(
    ios,
    token,
    `iOS request ID validation is missing ${token}`,
  );
}
forbidText(
  ios,
  'maximumClipboardRequestIdUtf8Bytes',
  'iOS must not retain the legacy permissive 256-byte request ID policy',
);
if (countMatches(ios, /Set\(arguments\.keys\) ==/g) < 3) {
  fail('iOS capability, copy, and clear requests must all reject additional keys');
}
requireText(
  ios,
  '(1...maximumClipboardTtlSeconds).contains(ttlSeconds)',
  'iOS must reject TTL values outside 1 through 600',
);
requireText(
  ios,
  'text.utf16.count <= maximumClipboardUtf8Bytes',
  'iOS must preflight oversized strings before UTF-8 measurement',
);
requireText(
  ios,
  'text.lengthOfBytes(using: .utf8) <= maximumClipboardUtf8Bytes',
  'iOS must enforce the actual UTF-8 payload limit',
);

const iosSensitiveWrite = section(
  ios,
  'private func copySensitiveToPasteboard(',
  'private func copyOrdinaryOwnedToPasteboard(',
  'iOS sensitive clipboard write',
);
requireText(
  iosSensitiveWrite,
  '.localOnly: true',
  'iOS sensitive writes must be localOnly',
);
requireText(
  iosSensitiveWrite,
  '.expirationDate: expirationDate',
  'iOS sensitive writes must use platform expiration',
);
const iosOrdinaryWrite = section(
  ios,
  'private func copyOrdinaryOwnedToPasteboard(',
  'private func finishClipboardWrite(',
  'iOS ordinary owned clipboard write',
);
requireText(
  iosOrdinaryWrite,
  '.expirationDate: expirationDate',
  'iOS ordinary owned writes must retain platform expiration',
);
forbidText(
  iosOrdinaryWrite,
  '.localOnly',
  'iOS ordinary owned writes must not claim local-only protection',
);
requireRegex(
  ios,
  /clipboardOwnershipByteCount\s*=\s*32\b/,
  'iOS ownership IDs must contain 256 random bits',
);
requireText(
  ios,
  'SecRandomCopyBytes(',
  'iOS ownership IDs must use SecRandomCopyBytes',
);
requireText(
  ios,
  'clipboardOwnership = ClipboardOwnershipRecord(',
  'iOS must retain the random ownership ID with its post-write changeCount',
);
const iosClear = section(
  ios,
  'private func handleClearOwnedClipboard(',
  'private static func parseClipboardCopyRequest(',
  'iOS owned clipboard clear',
);
for (const token of [
  'recordedOwnership.ownershipId == ownershipId',
  'pasteboard.changeCount == recordedOwnership.changeCount',
  'pasteboard.items = []',
  'status: "ownershipMismatch"',
  'status: "indeterminate"',
  'status: "cleared"',
]) {
  requireText(iosClear, token, `iOS owned clear is missing ${token}`);
}
forbidRegex(
  iosClear,
  /pasteboard\.(string|strings|data|value|itemProviders)\b/,
  'iOS owned clear must not read pasteboard payloads',
);
if (countMatches(iosClear, /pasteboard\.items\b/g) !== 1) {
  fail('iOS owned clear may only use pasteboard.items for the empty assignment');
}
const iosWriteResult = section(
  ios,
  'private static func clipboardWriteResult(',
  'private static func clipboardClearResult(',
  'iOS clipboard write result',
);
for (const field of [
  '"protocolVersion"',
  '"status"',
  '"ownershipId"',
  '"cleanupScheduled"',
]) {
  requireText(iosWriteResult, field, `iOS write result is missing ${field}`);
}
const iosClearResult = section(
  ios,
  'private static func clipboardClearResult(',
  'private static func unavailableClipboardResult(',
  'iOS clipboard clear result',
);
for (const field of ['"protocolVersion"', '"status"', '"ownershipId"']) {
  requireText(iosClearResult, field, `iOS clear result is missing ${field}`);
}
forbidText(
  iosClearResult,
  'cleanupScheduled',
  'iOS clear results must use the dedicated clear schema',
);

// Dart must preserve the same trust boundary: a sensitive-write failure is an
// outcome, never an implicit ordinary Clipboard.setData retry.
for (const token of [
  `const int toolboxSecureClipboardProtocolVersion = 1;`,
  `const int toolboxSecureClipboardMaximumTtlSeconds = 600;`,
  `const int toolboxSecureClipboardMaximumUtf8Bytes = 10 * 1024 * 1024;`,
  `const String toolboxSecureClipboardChannelName =`,
  `'getCapabilities'`,
  `'copySensitive'`,
  `'copyOrdinaryOwned'`,
  `'clearOwned'`,
  `'writtenWithPlatformHints'`,
  `'writtenOrdinary'`,
  `'knownNotWritten'`,
  `'indeterminate'`,
  `const int toolboxSecureClipboardMinimumRequestIdLength = 16;`,
  `const int toolboxSecureClipboardMaximumRequestIdLength = 128;`,
]) {
  requireText(
    dartServiceImplementation,
    token,
    `Dart clipboard service is missing ${token}`,
  );
}
requireText(
  dartServiceImplementation,
  `'requestId': createRequestId(),`,
  'Dart clearOwned must send a fresh requestId',
);
requireText(
  dartService,
  `if (!_isValidRequestId(requestId))`,
  'Dart must reject malformed request IDs before validating or sending text',
);
requireText(
  dartService,
  `return const ToolboxClipboardWriteResult.knownNotWritten();`,
  'Dart malformed request IDs must have a non-submitting known-not-written outcome',
);
for (const clearStatus of [
  `status != 'cleared'`,
  `status != 'ownershipMismatch'`,
  `status != 'indeterminate'`,
]) {
  requireText(
    dartServiceImplementation,
    clearStatus,
    `Dart clearOwned parser is missing ${clearStatus}`,
  );
}
const dartSensitiveWrite = section(
  dartService,
  'Future<ToolboxClipboardWriteResult> writeWithPlatformHints(',
  'Future<ToolboxClipboardWriteResult> writeOrdinaryOwned(',
  'Dart sensitive clipboard write',
);
forbidText(
  dartSensitiveWrite,
  '_ordinaryWriter(',
  'Dart sensitive writes must not call the ordinary writer',
);
forbidText(
  dartSensitiveWrite,
  'Clipboard.setData',
  'Dart sensitive writes must not contain a direct Clipboard fallback',
);
requireText(
  dartServiceImplementation,
  'Text has crossed the MethodChannel boundary.',
  'Dart native exceptions must retain indeterminate commit semantics',
);
requireText(
  dartServiceImplementation,
  'return const ToolboxClipboardWriteResult.indeterminate();',
  'Dart native exceptions must not become known-not-written fallback permission',
);
requireOrdered(dartServiceImplementation, [
  'Future<void> write() async',
  'await clearing.timeout(_methodTimeout)',
  '_pendingClear != null || !_isCurrentWrite(writeGeneration)',
  'throw StateError(',
  'await _ordinaryWriter(text)',
  'write().then(',
  'await completion.future.timeout(',
], 'Dart ordinary writes must wait for cleanup, refuse superseded writes, and bound completion');
for (const token of [
  'ToolboxSecureClipboardErrorCode.malformedUnicode',
  'ToolboxSecureClipboardErrorCode.textTooLarge',
  'utf8Bytes > maximumUtf8Bytes - bytesToAdd',
  'ttl <= Duration.zero',
  'ttl.inMicroseconds % Duration.microsecondsPerSecond != 0',
  'ttl.inSeconds > toolboxSecureClipboardMaximumTtlSeconds',
  '.timeout(_methodTimeout',
  'timedOut = true',
  '_writeGeneration',
  '_quarantineFallbackRecord',
  '_wipeIntList(encoded)',
]) {
  requireText(
    dartServiceImplementation,
    token,
    `Dart resource preflight is missing ${token}`,
  );
}

function collectFiles(directory, extension, output = []) {
  for (const entry of fs.readdirSync(directory, {withFileTypes: true})) {
    const candidate = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      collectFiles(candidate, extension, output);
    } else if (entry.isFile() && candidate.endsWith(extension)) {
      output.push(candidate);
    }
  }
  return output;
}

const dartClipboardApiPattern = /Clipboard\.(?:setData|getData)\s*\(/g;
const dartFiles = collectFiles(path.join(root, 'lib'), '.dart');
for (const dartPath of dartFiles) {
  const content = readRequired(dartPath);
  const matches = countMatches(content, dartClipboardApiPattern);
  if (dartPath === dartServicePath) {
    if (matches !== 2) {
      fail('Dart clipboard service must own exactly one ordinary read and one ordinary write adapter');
    }
  } else if (matches !== 0) {
    fail(`direct Clipboard API remains outside the service: ${path.relative(root, dartPath)}`);
  }
  if (
    dartPath !== dartCoordinatorPath &&
    dartPath !== sensitiveExitAuthorizationPath
  ) {
    forbidText(
      content,
      'SensitiveClipboardExitAuthorizationIssuer',
      `clipboard exit authorization issuer escaped its coordinator: ${path.relative(root, dartPath)}`,
    );
  }
}

for (const forbidden of [
  '_secureClipboardCopy',
  'copyAndScheduleClear',
  '_SensitiveClipboardClearer',
]) {
  forbidText(
    `${dartShared}\n${dartCoordinator}`,
    forbidden,
    `legacy Dart clipboard path remains: ${forbidden}`,
  );
}
for (const token of [
  'class SensitiveClipboardCoordinator with WidgetsBindingObserver',
  'Future<SensitiveClipboardGrant?> requestGrant(',
  'Future<bool> commitGrant(',
  'barrierDismissible: false',
  'canPop: false',
  "'crypto_clipboard_risk_dialog'",
  "'crypto_clipboard_fallback_dialog'",
  'allowOtpSessionRemember',
  'SensitiveClipboardExitAuthorizationIssuer.issue(',
  'isCurrent: current,',
  'invalidatePendingFlows()',
  'unawaited(_client.clearOwned(ownership));',
]) {
  requireText(dartCoordinator, token, `Dart clipboard coordinator is missing ${token}`);
}
requireText(
  dartCoordinator,
  'ToolboxUiTokens.editActionSize',
  'Clipboard confirmation actions must retain the shared 48dp touch target',
);
for (const token of [
  "import 'package:meta/meta.dart';",
  '@internal',
  'required bool Function() isCurrent,',
  'final bool Function() _isCurrent;',
  'static const Duration authorizationLifetime = Duration(seconds: 10);',
  'static final Stopwatch _monotonicClock = Stopwatch()..start();',
  'nowMicros >= _issuedAtMicros',
  'nowMicros < _expiresAtMicros',
  '_isCurrent();',
]) {
  requireText(
    sensitiveExitAuthorization,
    token,
    `clipboard exit authorization is missing ${token}`,
  );
}

const pageExpectations = new Map([
  [authenticatorV1UiPath, [
    '_persistence.consumeHotp(',
    'workspace.session.generateTotp(',
    '_secureSecret.copyCredentialToClipboardWithExitAuthorization(',
    '_secureSecret.revealCredential(',
    'code?.dispose();',
  ]],
  [otpUiPath, [
    'final WidgetBuilder authenticatorBuilder;',
    'child: authenticatorBuilder(context)',
  ]],
  [passwordGeneratorUiPath, [
    'ToolboxClipboardContentClass.credential',
  ]],
  [passwordVaultV1RecordsPath, [
    'passwordVaultV1Session?.revealField(',
    'passwordVaultV1SecureSecret.revealCredential(',
    '.copyCredentialToClipboardWithExitAuthorization(',
    'secret?.dispose();',
  ]],
  [asymmetricClipboardUiPath, [
    'ToolboxClipboardContentClass.privateKey',
  ]],
  [textCryptoClipboardUiPath, [
    'ToolboxClipboardContentClass.recoveredPlaintext',
    'ToolboxClipboardContentClass.encryptedEnvelope',
  ]],
  [shamirClipboardUiPath, [
    'copyAfterRiskConfirmation(',
    'ToolboxClipboardContentClass.shamirMaterial',
  ]],
  [contentMediaOutputUiPath, [
    'ToolboxClipboardContentClass.recoveredPlaintext',
  ]],
  [contentMediaDamageShareUiPath, [
    'ToolboxClipboardContentClass.bearerLink',
  ]],
  [steganographyLocalManagementPath, [
    'ToolboxClipboardContentClass.recoveredPlaintext',
  ]],
  [steganographyPublicSharePath, [
    'ToolboxClipboardContentClass.bearerLink',
  ]],
  [steganographyOutputPersistencePath, [
    'ToolboxClipboardContentClass.integrityMetadata',
  ]],
  [hashCheckClipboardUiPath, [
    'ToolboxClipboardContentClass.integrityMetadata',
  ]],
  [hmacClipboardUiPath, [
    'ToolboxClipboardContentClass.integrityMetadata',
  ]],
]);
for (const [fileName, tokens] of pageExpectations) {
  const filePath = path.isAbsolute(fileName)
    ? fileName
    : path.join(toolboxUiDirectory, fileName);
  const content = readRequired(filePath);
  const displayName = path.relative(root, filePath);
  for (const token of tokens) {
    requireText(content, token, `${displayName} is missing clipboard policy token ${token}`);
  }
}
const authenticatorV1Ui = readRequired(authenticatorV1UiPath);
const authenticatorNativeCodeAction = section(
  authenticatorV1Ui,
  'Future<void> _runCodeAction(',
  'Future<void> _changeCredential()',
  'Authenticator v1 native OTP reveal/copy flow',
);
requireOrdered(
  authenticatorNativeCodeAction,
  [
    '!await _ensureCredentialProtection(_maximumSeedBytes)',
    '!await _authorize(workspace: workspace, write: write)',
    'if (write &&',
    '(!mounted || !await confirmAuthenticatorHotp(context, account))',
    'await _clipboard.authorizeHandleOnlyCopy(',
    '? await _persistence.consumeHotp(',
    ': workspace.session.generateTotp(',
    'await _secureSecret.copyCredentialToClipboardWithExitAuthorization(',
    'await _secureSecret.revealCredential(',
    'code?.dispose();',
  ],
  'Authenticator v1 must authorize memory and rollback trust, commit HOTP, and keep OTP actions native-handle-only',
);
for (const forbidden of [
  'Clipboard.',
  'utf8.decode',
  'copyPlainTextForImmediateUse',
  'copyToDartStringForLegacyUse',
  'cvtCryptoSecretCopy',
  'code.toString()',
]) {
  forbidText(
    authenticatorNativeCodeAction,
    forbidden,
    `Authenticator v1 native OTP flow must not recover or coordinate plaintext in Dart (${forbidden})`,
  );
}
const passwordVaultNativeCopy = section(
  passwordVaultV1Ui,
  'Future<void> passwordVaultV1CopyRecord(',
  'Future<void> passwordVaultV1ChangeCredential(',
  'Password Vault v1 native clipboard flow',
);
requireOrdered(
  passwordVaultNativeCopy,
  [
    'await passwordVaultV1EnsureCredentialProtection()',
    'await passwordVaultV1AuthorizeRollbackAction(write: false)',
    '.authorizeHandleOnlyCopy(',
    'PasswordVaultV1RecordField.secret,',
    '.copyCredentialToClipboardWithExitAuthorization(',
    'secret?.dispose();',
  ],
  'Password Vault v1 must authorize memory and rollback trust before native handle-only clipboard copy',
);
for (const forbidden of [
  'readPassword(',
  'copyPlainTextForImmediateUse',
  'copyToDartStringForLegacyUse',
  'Clipboard.',
  'utf8.decode',
]) {
  forbidText(
    passwordVaultNativeCopy,
    forbidden,
    `Password Vault v1 native clipboard flow must not recover plaintext in Dart (${forbidden})`,
  );
}

const dartAuthorizedCredentialCopy = section(
  secureSecretService,
  'copyCredentialToClipboardWithExitAuthorization(',
  'Future<ToolboxSecureSecretActionResult> _copyCredentialToClipboard(',
  'Dart authorized credential clipboard boundary',
);
requireOrdered(
  dartAuthorizedCredentialCopy,
  [
    '!HighRiskSessionPolicy.canUseSensitiveSurface',
    '!authorization.consume()',
    'return _copyCredentialToClipboard(credential, ttl: ttl);',
  ],
  'Dart native credential clipboard boundary must consume an explicit single-use authorization',
);
const dartNativeCredentialCopy = section(
  secureSecretService,
  'Future<ToolboxSecureSecretActionResult> _copyCredentialToClipboard(',
  'Future<ToolboxSecureSecretActionResult> clearOwnedClipboard(',
  'Dart native credential clipboard adapter',
);
requireOrdered(
  dartNativeCredentialCopy.replace(/(\.invokeMethod<Object\?>\()\s+/g, '$1'),
  [
    'final lease = credential.duplicate();',
    ".invokeMethod<Object?>('copyCredentialToClipboard'",
    "'handle': lease.handleForNativePlatformUse",
    "'ttlSeconds': ttl.inSeconds",
    'lease.dispose();',
  ],
  'Dart native credential clipboard adapter must transfer only a leased opaque handle and TTL',
);
for (const forbidden of [
  "'text':",
  'Clipboard.',
  'utf8.decode',
  'copyPlainTextForImmediateUse',
  'copyToDartStringForLegacyUse',
]) {
  forbidText(
    dartNativeCredentialCopy,
    forbidden,
    `Dart native credential clipboard adapter leaked a plaintext path (${forbidden})`,
  );
}

for (const [platform, content, tokens] of [
  ['Android secure-secret plugin', androidSecureSecretPlugin, [
    'copyCredentialToClipboard',
    'decodeClipboard(arguments)',
    'clipboard.copy(request.handle, request.ttlSeconds)',
  ]],
  ['Android secure-secret clipboard', androidSecureSecretClipboard, [
    'SecureSecretNative.copyCredentialUtf16(handle)',
    'ClipDescription.EXTRA_IS_SENSITIVE',
    'secret.clear()',
    'clipboard.clearPrimaryClip()',
  ]],
  ['iOS secure-secret clipboard', iosSecureSecretPlugin, [
    'consumeCredentialString(',
    'handle: request.handle',
    '.localOnly: true',
    '.expirationDate: Date().addingTimeInterval(',
    'pasteboard.changeCount == expected',
  ]],
  ['macOS secure-secret clipboard', macosSecureSecretPlugin, [
    'consumeCredentialString(',
    'handle: request.handle',
    'pasteboard.setString(secret, forType: .string)',
    'pasteboard.changeCount == expected',
  ]],
  ['Windows secure-secret clipboard', windowsSecureSecret, [
    'DecodeClipboard(call.arguments())',
    'ReadCredential(configuration->handle, &characters)',
    'clipboard_lease_.Write(',
    'clipboard_lease_.FinishCredentialWrite(clipboard_outcome)',
    'outcome.status = "clipboardUnconfirmed"',
    '::SecureZeroMemory(characters.data()',
    'clipboard_lease_.ClearOwned(clipboard_ownership_id_);',
  ]],
  ['Linux secure-secret clipboard', linuxSecureSecret, [
    'DecodeClipboard(arguments, &configuration)',
    'ReadCredentialUtf8(configuration.handle, &text, &text_length)',
    'ClipboardLease().Write(',
    'CoreApi().secure_zero(reinterpret_cast<uint8_t*>(text)',
    'ClipboardLease().ClearOwned();',
  ]],
]) {
  for (const token of tokens) {
    requireText(
      content,
      token,
      `${platform} is missing handle-only clipboard invariant ${token}`,
    );
  }
}

for (const [content, tokens, description] of [
  [clipboardServiceTest, [
    'native failure after text submission is indeterminate with no retry',
    'invalid TTL and oversized text perform zero platform work',
    'native clear sends request identity and parses dedicated result',
    'request IDs are rejected before text reaches any writer',
    'ordinary fallback timeout is bounded and quarantines late success',
    'newer ordinary generation wins and late older completion is quarantined',
    'newer native generation wins and stale ownership is quarantined',
  ], 'clipboard service tests'],
  [clipboardDialogTest, [
    'ordinary fallback requires an independent second confirmation',
    'OTP risk consent is session-only and reset by lifecycle',
    'late committed write after lifecycle is cleared by ownership',
    'oversized text reaches no native write after confirmation',
  ], 'clipboard dialog tests'],
  [clipboardOwnershipTest, [
    'preserves later user content when read is denied',
    'erases only a matching current value',
  ], 'clipboard ownership tests'],
]) {
  for (const token of tokens) {
    requireText(content, token, `${description} are missing ${token}`);
  }
}

for (const key of [
  'toolbox.crypto.clipboard.risk_title',
  'toolbox.crypto.clipboard.risk_body',
  'toolbox.crypto.clipboard.fallback_title',
  'toolbox.crypto.clipboard.fallback_body',
  'toolbox.crypto.clipboard.fallback_continue',
  'toolbox.crypto.clipboard.otp_remember_session',
  'toolbox.crypto.clipboard.copy_indeterminate',
  'toolbox.crypto.clipboard.too_large',
]) {
  requireText(catalog, `${key},`, `i18n catalog is missing ${key}`);
}

// Pure ownership models keep the security property explicit: replacing a clip
// invalidates an older timer, and an external pasteboard mutation must never be
// cleared merely because its text happens to match.
function newAndroidOwnershipModel() {
  return {descriptionOwnership: null, generation: 0, pending: null};
}

function androidModelWrite(model, ownershipId) {
  model.generation += 1;
  model.descriptionOwnership = ownershipId;
  model.pending = {ownershipId, generation: model.generation};
}

function androidModelExpire(model, pending) {
  if (
    pending.generation === model.generation &&
    pending.ownershipId === model.descriptionOwnership
  ) {
    model.descriptionOwnership = null;
    return true;
  }
  return false;
}

const androidModel = newAndroidOwnershipModel();
androidModelWrite(androidModel, 'first');
const staleAndroidTimer = androidModel.pending;
androidModelWrite(androidModel, 'second');
if (androidModelExpire(androidModel, staleAndroidTimer)) {
  fail('Android ownership model allowed a stale timer to clear a replacement');
}
androidModel.descriptionOwnership = 'external';
if (androidModelExpire(androidModel, androidModel.pending)) {
  fail('Android ownership model cleared externally replaced clipboard content');
}

function iosModelClear(record, suppliedOwnershipId, currentChangeCount) {
  return (
    record !== null &&
    record.ownershipId === suppliedOwnershipId &&
    record.changeCount === currentChangeCount
  );
}

const iosRecord = {ownershipId: 'owned', changeCount: 7};
if (!iosModelClear(iosRecord, 'owned', 7)) {
  fail('iOS ownership model rejected its exact ownership/changeCount pair');
}
if (
  iosModelClear(iosRecord, 'other', 7) ||
  iosModelClear(iosRecord, 'owned', 8)
) {
  fail('iOS ownership model cleared after ownership or changeCount replacement');
}

console.log(
  'Secure clipboard audit passed: structured protocol, strict TTL/schema, platform hints, and ownership-only cleanup verified.',
);
