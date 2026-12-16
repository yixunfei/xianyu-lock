import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_strategy.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(SecureInputRuntime.resetForTesting);
  tearDown(SecureInputRuntime.resetForTesting);

  _registerRouterInvalidationTest();
  _registerPlatformRouteTests();
  _registerFlutterRouteTests();
  _registerSystemImePayloadRouteTest();
  _registerActiveInvalidationTest();
  _registerRuntimeInstallationTests();
  _registerRuntimeLatchTests();
}

void _registerRouterInvalidationTest() {
  test(
    'mode router disposes a credential returned after invalidation',
    () async {
      final pending = Completer<ToolboxSecureSecretResult>();
      final flutterStrategy = _FakeStrategy(
        mode: SecureInputMode.flutterSecure,
        result: pending.future,
      );
      final nativeStrategy = _FakeStrategy(
        mode: SecureInputMode.platformNative,
        result: Future<ToolboxSecureSecretResult>.value(
          ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.unavailable,
          ),
        ),
      );
      final router = SecureInputStrategyRouter(
        mode: SecureInputMode.flutterSecure,
        strategies: <SecureInputStrategy>[flutterStrategy, nativeStrategy],
      );
      final lateHandle = _FakeCredentialHandle();
      final resultFuture = router.prompt(_prompt);

      router.invalidateAll();
      pending.complete(ToolboxSecureSecretResult.accepted(lateHandle));
      final result = await resultFuture;

      expect(result.status, ToolboxSecureSecretStatus.cancelled);
      expect(lateHandle.disposeCount, 1);
      expect(flutterStrategy.invalidations, 1);
      expect(nativeStrategy.invalidations, 1);
      expect(router.blocked, isTrue);
    },
  );
}

void _registerPlatformRouteTests() {
  test('mode router invokes only the configured native strategy', () async {
    final flutterStrategy = _FakeStrategy(
      mode: SecureInputMode.flutterSecure,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    final nativeStrategy = _FakeStrategy(
      mode: SecureInputMode.platformNative,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(ToolboxSecureSecretStatus.cancelled),
      ),
    );
    final router = SecureInputStrategyRouter(
      mode: SecureInputMode.platformNative,
      strategies: <SecureInputStrategy>[flutterStrategy, nativeStrategy],
    );

    final result = await router.prompt(_prompt);

    expect(result.status, ToolboxSecureSecretStatus.cancelled);
    expect(flutterStrategy.promptCount, 0);
    expect(nativeStrategy.promptCount, 1);
  });

  test('native mode uses the per-call platform prompt', () async {
    final flutterStrategy = _FakeStrategy(
      mode: SecureInputMode.flutterSecure,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    final nativeStrategy = _FakeStrategy(
      mode: SecureInputMode.platformNative,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    final router = SecureInputStrategyRouter(
      mode: SecureInputMode.platformNative,
      strategies: <SecureInputStrategy>[flutterStrategy, nativeStrategy],
    );
    var perCallCount = 0;

    final result = await router.prompt(
      _prompt,
      platformPrompt: () async {
        perCallCount += 1;
        return ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.cancelled,
        );
      },
    );

    expect(result.status, ToolboxSecureSecretStatus.cancelled);
    expect(perCallCount, 1);
    expect(nativeStrategy.promptCount, 0);
  });
}

void _registerFlutterRouteTests() {
  test('flutter mode ignores the per-call platform prompt', () async {
    final flutterStrategy = _FakeStrategy(
      mode: SecureInputMode.flutterSecure,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(ToolboxSecureSecretStatus.cancelled),
      ),
    );
    final nativeStrategy = _FakeStrategy(
      mode: SecureInputMode.platformNative,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    final router = SecureInputStrategyRouter(
      mode: SecureInputMode.flutterSecure,
      strategies: <SecureInputStrategy>[flutterStrategy, nativeStrategy],
    );
    var perCallCount = 0;

    await router.prompt(
      _prompt,
      platformPrompt: () async {
        perCallCount += 1;
        return ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        );
      },
    );

    expect(perCallCount, 0);
    expect(flutterStrategy.promptCount, 1);
  });

  test('flutter mode forwards the owning page prompt coordinator', () async {
    final flutterStrategy = _FakeStrategy(
      mode: SecureInputMode.flutterSecure,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(ToolboxSecureSecretStatus.cancelled),
      ),
    );
    final nativeStrategy = _FakeStrategy(
      mode: SecureInputMode.platformNative,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    final router = SecureInputStrategyRouter(
      mode: SecureInputMode.flutterSecure,
      strategies: <SecureInputStrategy>[flutterStrategy, nativeStrategy],
    );
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);

    await router.prompt(_prompt, promptInteractionCoordinator: coordinator);

    expect(flutterStrategy.latestCoordinator, same(coordinator));
  });
}

void _registerSystemImePayloadRouteTest() {
  test(
    'flutter mode routes an opted-in payload to the native prompt',
    () async {
      final flutterStrategy = _FakeStrategy(
        mode: SecureInputMode.flutterSecure,
        result: Future<ToolboxSecureSecretResult>.value(
          ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.unavailable,
          ),
        ),
      );
      final nativeStrategy = _FakeStrategy(
        mode: SecureInputMode.platformNative,
        result: Future<ToolboxSecureSecretResult>.value(
          ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.unavailable,
          ),
        ),
      );
      final router = SecureInputStrategyRouter(
        mode: SecureInputMode.flutterSecure,
        strategies: <SecureInputStrategy>[flutterStrategy, nativeStrategy],
      );
      var perCallCount = 0;

      final result = await router.prompt(
        _systemImePayloadPrompt,
        platformPrompt: () async {
          perCallCount += 1;
          return ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.cancelled,
          );
        },
      );

      expect(result.status, ToolboxSecureSecretStatus.cancelled);
      expect(perCallCount, 1);
      expect(flutterStrategy.promptCount, 0);
      expect(nativeStrategy.promptCount, 0);
    },
  );
}

void _registerActiveInvalidationTest() {
  test(
    'active invalidation cancels an operation without blocking the router',
    () async {
      final first = Completer<ToolboxSecureSecretResult>();
      final flutterStrategy = _SequencedFakeStrategy(
        mode: SecureInputMode.flutterSecure,
        results: <Future<ToolboxSecureSecretResult>>[
          first.future,
          Future<ToolboxSecureSecretResult>.value(
            ToolboxSecureSecretResult.outcome(
              ToolboxSecureSecretStatus.cancelled,
            ),
          ),
        ],
      );
      final nativeStrategy = _FakeStrategy(
        mode: SecureInputMode.platformNative,
        result: Future<ToolboxSecureSecretResult>.value(
          ToolboxSecureSecretResult.outcome(
            ToolboxSecureSecretStatus.unavailable,
          ),
        ),
      );
      final router = SecureInputStrategyRouter(
        mode: SecureInputMode.flutterSecure,
        strategies: <SecureInputStrategy>[flutterStrategy, nativeStrategy],
      );
      final lateHandle = _FakeCredentialHandle();
      final firstResult = router.prompt(_prompt);

      router.invalidateActive();
      first.complete(ToolboxSecureSecretResult.accepted(lateHandle));

      expect((await firstResult).status, ToolboxSecureSecretStatus.cancelled);
      expect(lateHandle.disposeCount, 1);
      expect(router.blocked, isFalse);
      expect(
        (await router.prompt(_prompt)).status,
        ToolboxSecureSecretStatus.cancelled,
      );
      expect(flutterStrategy.promptCount, 2);
    },
  );
}

void _registerRuntimeInstallationTests() {
  test('runtime rejects an in-process mode switch and stays blocked', () {
    final flutterStrategy = _FakeStrategy(
      mode: SecureInputMode.flutterSecure,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    final nativeStrategy = _FakeStrategy(
      mode: SecureInputMode.platformNative,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    SecureInputRuntime.install(
      mode: SecureInputMode.flutterSecure,
      flutterStrategy: flutterStrategy,
      platformStrategy: nativeStrategy,
    );
    expect(
      () => SecureInputRuntime.install(
        mode: SecureInputMode.platformNative,
        flutterStrategy: flutterStrategy,
        platformStrategy: nativeStrategy,
      ),
      throwsStateError,
    );
    expect(SecureInputRuntime.blocked, isTrue);
    expect(flutterStrategy.invalidations, 1);
    expect(nativeStrategy.invalidations, 1);
  });

  test('runtime fails closed before a process mode is installed', () async {
    var platformPromptCount = 0;

    final result = await SecureInputRuntime.routePrompt(
      _prompt,
      platformPrompt: () async {
        platformPromptCount += 1;
        return ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.cancelled,
        );
      },
    );

    expect(result.status, ToolboxSecureSecretStatus.unavailable);
    expect(platformPromptCount, 0);
  });
}

void _registerRuntimeLatchTests() {
  test('uninstall preserves the process mode latch', () {
    final flutterStrategy = _FakeStrategy(
      mode: SecureInputMode.flutterSecure,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    final nativeStrategy = _FakeStrategy(
      mode: SecureInputMode.platformNative,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    SecureInputRuntime.install(
      mode: SecureInputMode.flutterSecure,
      flutterStrategy: flutterStrategy,
      platformStrategy: nativeStrategy,
    );

    SecureInputRuntime.uninstall(flutterStrategy);

    expect(SecureInputRuntime.installed, isFalse);
    expect(
      () => SecureInputRuntime.install(
        mode: SecureInputMode.platformNative,
        flutterStrategy: flutterStrategy,
        platformStrategy: nativeStrategy,
      ),
      throwsStateError,
    );
    expect(SecureInputRuntime.blocked, isTrue);
  });

  test('a blocked runtime cannot be re-enabled before restart', () async {
    final flutterStrategy = _FakeStrategy(
      mode: SecureInputMode.flutterSecure,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(ToolboxSecureSecretStatus.cancelled),
      ),
    );
    final nativeStrategy = _FakeStrategy(
      mode: SecureInputMode.platformNative,
      result: Future<ToolboxSecureSecretResult>.value(
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
        ),
      ),
    );
    SecureInputRuntime.install(
      mode: SecureInputMode.flutterSecure,
      flutterStrategy: flutterStrategy,
      platformStrategy: nativeStrategy,
    );
    SecureInputRuntime.blockAndInvalidate();
    SecureInputRuntime.uninstall(flutterStrategy);

    SecureInputRuntime.install(
      mode: SecureInputMode.flutterSecure,
      flutterStrategy: flutterStrategy,
      platformStrategy: nativeStrategy,
    );
    final result = await SecureInputRuntime.routePrompt(
      _prompt,
      platformPrompt: () => nativeStrategy.prompt(_prompt),
    );

    expect(SecureInputRuntime.blocked, isTrue);
    expect(result.status, ToolboxSecureSecretStatus.unavailable);
    expect(flutterStrategy.promptCount, 0);
  });
}

const _prompt = ToolboxSecureSecretPrompt(
  title: 'Credential',
  message: 'Enter credential',
  confirmLabel: 'Confirm',
  cancelLabel: 'Cancel',
  invalidLabel: 'Invalid',
  maximumUtf8Bytes: 64,
);

const _systemImePayloadPrompt = ToolboxSecureSecretPrompt(
  title: 'Payload',
  message: 'Enter payload',
  confirmLabel: 'Confirm',
  cancelLabel: 'Cancel',
  invalidLabel: 'Invalid',
  maximumUtf8Bytes: 64,
  kind: SensitiveValueKind.decryptedDetail,
  allowSystemIme: true,
);

final class _FakeStrategy implements SecureInputStrategy {
  _FakeStrategy({required this.mode, required this.result});

  @override
  final SecureInputMode mode;
  final Future<ToolboxSecureSecretResult> result;
  int invalidations = 0;
  int promptCount = 0;
  ToolboxNativePromptInteractionCoordinator? latestCoordinator;

  @override
  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) {
    promptCount += 1;
    latestCoordinator = promptInteractionCoordinator;
    return result;
  }

  @override
  void invalidate() {
    invalidations += 1;
  }
}

final class _FakeCredentialHandle implements CryptoNativeCredentialHandle {
  int disposeCount = 0;

  @override
  int get handleForNativePlatformUse => 1;

  @override
  int get unicodeScalarLength => 1;

  @override
  int get utf16Length => 1;

  @override
  int get utf8Length => 1;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeCredentialHandle duplicate() => _FakeCredentialHandle();

  @override
  bool equals(CryptoNativeCredentialHandle other) => identical(this, other);

  @override
  void dispose() {
    disposeCount += 1;
  }
}

final class _SequencedFakeStrategy implements SecureInputStrategy {
  _SequencedFakeStrategy({required this.mode, required this.results});

  @override
  final SecureInputMode mode;
  final List<Future<ToolboxSecureSecretResult>> results;
  int invalidations = 0;
  int promptCount = 0;

  @override
  void invalidate() {
    invalidations += 1;
  }

  @override
  Future<ToolboxSecureSecretResult> prompt(
    ToolboxSecureSecretPrompt prompt, {
    ToolboxNativePromptInteractionCoordinator? promptInteractionCoordinator,
  }) {
    final result = results[promptCount];
    promptCount += 1;
    return result;
  }
}
