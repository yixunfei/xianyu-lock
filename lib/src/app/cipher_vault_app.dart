import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';

import '../i18n/app_i18n.dart';
import '../services/secure_input/secure_input_models.dart';
import '../services/secure_input/platform_native_secure_input_strategy.dart';
import '../services/secure_input/secure_input_runtime.dart';
import '../services/secure_input/secure_security_boundary.dart';
import '../services/toolbox_secure_secret.dart';
import '../ui/pages/toolbox_crypto_security_runtime.dart';
import '../ui/shared/secure_input/flutter_secure_input_strategy.dart';
import 'cipher_vault_settings_controller.dart';
import 'cipher_vault_routes.dart';
import 'clipboard_cleanup_notices.dart';
import 'export_recovery_notices.dart';
import 'non_sensitive_navigation_observer.dart';

class CipherVaultApp extends StatefulWidget {
  const CipherVaultApp({super.key, this.settingsController});

  final CipherVaultSettingsController? settingsController;

  static const List<Locale> supportedLocales = <Locale>[
    Locale('zh'),
    Locale('en'),
    Locale('ja'),
    Locale('de'),
    Locale('fr'),
    Locale('es'),
    Locale('ru'),
  ];

  @override
  State<CipherVaultApp> createState() => _CipherVaultAppState();
}

class _CipherVaultAppState extends State<CipherVaultApp> {
  final GlobalKey<NavigatorState> _navigatorKey = GlobalKey<NavigatorState>();
  late final _recovery = ExportRecoveryNotices(_navigatorKey);
  late final _clipboardNotices = ClipboardCleanupNotices(_navigatorKey);
  final ToolboxSecureSecretService _secureSecretService =
      ToolboxSecureSecretService();
  late final CipherVaultSettingsController _settingsController =
      widget.settingsController ?? CipherVaultSettingsController();
  late final FlutterSecureInputStrategy _secureInputStrategy =
      FlutterSecureInputStrategy(navigatorKey: _navigatorKey);
  late final PlatformNativeSecureInputStrategy _platformInputStrategy =
      _secureSecretService.createPlatformNativeInputStrategy();
  late final SecureSecurityBoundaryController _securityBoundaryController =
      SecureSecurityBoundaryController(onBoundary: _handleSecurityBoundary);
  final _navigationRetention = NonSensitiveNavigationObserver();
  bool _securityBoundaryStarted = false;
  bool _workspaceLockScheduled = false;

  @override
  void initState() {
    super.initState();
    _settingsController.addListener(_synchronizeSecureInputMode);
    _synchronizeSecureInputMode();
    primeFileCryptoTempSessionsAtStartup();
    _recovery.start();
    _clipboardNotices.start();
    if (widget.settingsController == null) {
      _settingsController.load();
    }
  }

  @override
  void dispose() {
    _settingsController.removeListener(_synchronizeSecureInputMode);
    _recovery.dispose();
    _clipboardNotices.dispose();
    unawaited(_securityBoundaryController.dispose());
    SecureInputRuntime.uninstall(_secureInputStrategy);
    if (widget.settingsController == null) {
      _settingsController.dispose();
    }
    super.dispose();
  }

  void _synchronizeSecureInputMode() {
    if (!_settingsController.loaded ||
        _settingsController.secureInputRestartRequired) {
      return;
    }
    if (SecureInputRuntime.installed) {
      if (SecureInputRuntime.mode != _settingsController.secureInputMode) {
        SecureInputRuntime.blockAndInvalidate();
      }
      return;
    }
    SecureInputRuntime.install(
      mode: _settingsController.secureInputMode,
      flutterStrategy: _secureInputStrategy,
      platformStrategy: _platformInputStrategy,
    );
    SecureInputRuntime.requireNativeBoundarySynchronization();
    if (!_securityBoundaryStarted) {
      _securityBoundaryStarted = true;
      unawaited(
        _securityBoundaryController.start(
          highRiskMode: _settingsController.secureInputMode.isHighRisk,
        ),
      );
    }
  }

  void _handleSecurityBoundary(SecureSecurityBoundaryState state) {
    if (!mounted ||
        !SecureInputRuntime.mode.isHighRisk ||
        _workspaceLockScheduled) {
      return;
    }
    // Session invalidation has already occurred in the boundary controller.
    // Only ordinary host blur may retain navigation; hard/protection failures
    // still remove every route. Each retained tool clears its own state.
    if (retainNonSensitiveContextForBoundary(
          state,
          enabled: _settingsController.retainNonSensitiveStateOnBlur,
        ) &&
        _navigationRetention.clearRetainedTools()) {
      return;
    }
    _workspaceLockScheduled = true;
    unawaited(_lockWorkspaceAfterSecureInputCloses());
  }

  Future<void> _lockWorkspaceAfterSecureInputCloses() async {
    await _secureInputStrategy.waitUntilIdle();
    _workspaceLockScheduled = false;
    if (!mounted || !SecureInputRuntime.mode.isHighRisk) {
      return;
    }
    final navigator = _navigatorKey.currentState;
    if (navigator == null) {
      return;
    }
    unawaited(
      navigator.pushAndRemoveUntil<void>(
        MaterialPageRoute<void>(
          settings: const RouteSettings(name: '/'),
          builder: (_) => const CryptoSecurityHubPage(),
        ),
        (_) => false,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    return CipherVaultSettingsScope(
      controller: _settingsController,
      child: AnimatedBuilder(
        animation: _settingsController,
        builder: (context, _) {
          return MaterialApp(
            navigatorKey: _navigatorKey,
            navigatorObservers: [_navigationRetention],
            onGenerateRoute: generateCipherVaultRoute,
            debugShowCheckedModeBanner: false,
            builder: (context, child) => Stack(
              children: <Widget>[
                ?child,
                if (_settingsController.secureInputRestartRequired)
                  const _SecureModeRestartOverlay(),
              ],
            ),
            locale: _settingsController.locale,
            onGenerateTitle: (context) {
              final i18n = AppI18n(
                Localizations.localeOf(context).languageCode,
              );
              return i18n.t('cipher_vault.app.title');
            },
            theme: _theme(
              Brightness.light,
              _settingsController.density,
              _settingsController.accentTheme,
            ),
            darkTheme: _theme(
              Brightness.dark,
              _settingsController.density,
              _settingsController.accentTheme,
            ),
            themeMode: _settingsController.themeMode,
            localizationsDelegates: const <LocalizationsDelegate<dynamic>>[
              GlobalMaterialLocalizations.delegate,
              GlobalCupertinoLocalizations.delegate,
              GlobalWidgetsLocalizations.delegate,
            ],
            supportedLocales: CipherVaultApp.supportedLocales,
            home: const CryptoSecurityHubPage(),
          );
        },
      ),
    );
  }

  ThemeData _theme(
    Brightness brightness,
    CipherVaultDensity density,
    CipherVaultAccentTheme accentTheme,
  ) {
    final scheme = ColorScheme.fromSeed(
      seedColor: accentTheme.seedColor,
      brightness: brightness,
    );
    final compact = density == CipherVaultDensity.compact;
    return ThemeData(
      useMaterial3: true,
      visualDensity: density.visualDensity,
      colorScheme: scheme,
      scaffoldBackgroundColor: brightness == Brightness.light
          ? const Color(0xFFF5F7F4)
          : const Color(0xFF101418),
      appBarTheme: AppBarTheme(
        centerTitle: false,
        backgroundColor: brightness == Brightness.light
            ? const Color(0xFFF8FAF7)
            : const Color(0xFF111820),
        foregroundColor: scheme.onSurface,
        elevation: 0,
        scrolledUnderElevation: 1,
        titleTextStyle: TextStyle(
          color: scheme.onSurface,
          fontSize: compact ? 18 : 20,
          fontWeight: FontWeight.w800,
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: scheme.surfaceContainerLowest,
        border: OutlineInputBorder(borderRadius: BorderRadius.circular(8)),
        contentPadding: EdgeInsets.symmetric(
          horizontal: 14,
          vertical: compact ? 10 : 14,
        ),
      ),
      cardTheme: CardThemeData(
        elevation: 0,
        shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
      ),
      chipTheme: ChipThemeData(
        side: BorderSide(color: scheme.outlineVariant),
        labelStyle: TextStyle(
          color: scheme.onSurfaceVariant,
          fontWeight: FontWeight.w700,
        ),
        selectedColor: scheme.primaryContainer,
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          minimumSize: const Size(48, 48),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          minimumSize: const Size(48, 48),
          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(8)),
        ),
      ),
    );
  }
}

final class _SecureModeRestartOverlay extends StatelessWidget {
  const _SecureModeRestartOverlay();

  @override
  Widget build(BuildContext context) {
    final i18n = AppI18n(Localizations.localeOf(context).languageCode);
    return Positioned.fill(
      child: Material(
        color: Theme.of(context).colorScheme.surface,
        child: SafeArea(
          child: Center(
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 520),
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  children: <Widget>[
                    const Icon(Icons.restart_alt_rounded, size: 52),
                    const SizedBox(height: 16),
                    Text(
                      i18n.t('cipher_vault.settings.secure_input_mode.pending'),
                      textAlign: TextAlign.center,
                      style: Theme.of(context).textTheme.titleMedium,
                    ),
                    const SizedBox(height: 8),
                    Text(
                      i18n.t(
                        'cipher_vault.settings.secure_input_mode.manual_restart',
                      ),
                      textAlign: TextAlign.center,
                    ),
                  ],
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}
