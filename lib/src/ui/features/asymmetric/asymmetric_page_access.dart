import 'dart:io';

import 'asymmetric_page_base.dart';
import 'asymmetric_page_dependencies.dart';

mixin AsymmetricPageAccess<TConfig extends AsymmetricPageConfig>
    on AsymmetricPageStateBase<TConfig> {
  @override
  Future<void> asymmetricInitializeAccessGate() async {
    if (widget.bypassAccessGateForTesting) {
      if (!mounted) {
        return;
      }
      setState(() {
        asymmetricAccessStatus = AsymmetricAccessStatus.unlocked;
        asymmetricAccessError = null;
      });
      await asymmetricReloadManagedKeys();
      return;
    }
    final epoch = ++asymmetricAccessEpoch;
    try {
      final onboardingComplete = await asymmetricAccessPolicyStore
          .isOnboardingComplete();
      final capability = await inspectToolboxAsymmetricKeyAuthentication(
        asymmetricKeyAuthenticator,
        platformSupportedForTesting:
            widget.deviceAuthenticationPlatformSupportedForTesting,
      );
      if (!_asymmetricAcceptsAccessEpoch(epoch)) {
        return;
      }
      asymmetricAccessCapability = capability;
      if (!onboardingComplete) {
        setState(() {
          asymmetricAccessStatus = AsymmetricAccessStatus.locked;
          asymmetricAccessSetupRequired = true;
          asymmetricAccessError = null;
        });
        await _showAsymmetricAccessSetupDialog();
        return;
      }
      asymmetricAccessSetupRequired = false;
      await _continueAsymmetricAccess(capability);
    } on Object {
      if (_asymmetricAcceptsAccessEpoch(epoch)) {
        _setAsymmetricAccessFailure(
          'toolbox.crypto.asymmetric.access_policy_failed',
        );
      }
    }
  }

  @override
  Widget asymmetricBuildAccessGatePanel(BuildContext context) {
    final checking =
        asymmetricAccessStatus == AsymmetricAccessStatus.checking ||
        asymmetricAccessStatus == AsymmetricAccessStatus.authenticating;
    final messageKey = switch (asymmetricAccessStatus) {
      AsymmetricAccessStatus.checking =>
        'toolbox.crypto.asymmetric.access_checking',
      AsymmetricAccessStatus.authenticating =>
        'toolbox.crypto.asymmetric.access_authenticating',
      AsymmetricAccessStatus.locked when asymmetricAccessSetupRequired =>
        'toolbox.crypto.asymmetric.access_setup_required',
      AsymmetricAccessStatus.locked =>
        asymmetricAccessError ?? 'toolbox.crypto.asymmetric.access_locked',
      AsymmetricAccessStatus.unlocked =>
        'toolbox.crypto.asymmetric.access_unlocked',
    };
    return CryptoToolSettingsPanel(
      title: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.access_section',
      ),
      subtitle: cryptoToolText(
        context,
        'toolbox.crypto.asymmetric.access_subtitle',
      ),
      children: <Widget>[
        CryptoToolPreviewFrame(
          child: Row(
            children: <Widget>[
              SizedBox(
                width: 28,
                height: 28,
                child: checking
                    ? const CircularProgressIndicator(strokeWidth: 3)
                    : const Icon(Icons.lock_rounded),
              ),
              const SizedBox(width: 12),
              Expanded(child: Text(cryptoToolText(context, messageKey))),
            ],
          ),
        ),
        if (!checking &&
            asymmetricAccessStatus != AsymmetricAccessStatus.unlocked) ...[
          const SizedBox(height: 12),
          SizedBox(
            width: double.infinity,
            child: FilledButton.icon(
              key: const ValueKey<String>('asymmetric_access_unlock_button'),
              onPressed: asymmetricAccessSetupRequired
                  ? _showAsymmetricAccessSetupDialog
                  : asymmetricRetryAccessAuthentication,
              icon: const Icon(Icons.fingerprint_rounded),
              label: Text(
                cryptoToolText(
                  context,
                  asymmetricAccessSetupRequired
                      ? 'toolbox.crypto.asymmetric.access_setup_button'
                      : 'toolbox.crypto.asymmetric.access_retry_button',
                ),
              ),
            ),
          ),
        ],
      ],
    );
  }

  @override
  Future<void> asymmetricRetryAccessAuthentication() async {
    if (asymmetricAccessStatus == AsymmetricAccessStatus.authenticating) {
      return;
    }
    // A committed policy write may finish after a lifecycle boundary but
    // before the setup flag is cleared. Resume from the durable marker, never
    // from that stale UI cache, or the setup dialog can reopen indefinitely.
    final epoch = ++asymmetricAccessEpoch;
    try {
      final onboardingComplete = await asymmetricAccessPolicyStore
          .isOnboardingComplete();
      if (!_asymmetricAcceptsAccessEpoch(epoch)) {
        return;
      }
      asymmetricAccessSetupRequired = !onboardingComplete;
      if (!onboardingComplete) {
        setState(() {
          asymmetricAccessStatus = AsymmetricAccessStatus.locked;
          asymmetricAccessSetupRequired = true;
          asymmetricAccessError = null;
        });
        return;
      }
      setState(() {
        asymmetricAccessSetupRequired = false;
      });
      final capability = await inspectToolboxAsymmetricKeyAuthentication(
        asymmetricKeyAuthenticator,
        platformSupportedForTesting:
            widget.deviceAuthenticationPlatformSupportedForTesting,
      );
      if (!_asymmetricAcceptsAccessEpoch(epoch)) {
        return;
      }
      asymmetricAccessCapability = capability;
      await _continueAsymmetricAccess(capability);
    } on Object {
      if (_asymmetricAcceptsAccessEpoch(epoch)) {
        _setAsymmetricAccessFailure(
          'toolbox.crypto.asymmetric.access_policy_failed',
        );
      }
    }
  }

  Future<void> _showAsymmetricAccessSetupDialog() async {
    if (!mounted || asymmetricAccessDialogVisible) {
      return;
    }
    asymmetricAccessDialogVisible = true;
    final capability = asymmetricAccessCapability;
    final available =
        capability?.availability ==
        ToolboxAsymmetricKeyAuthenticationAvailability.available;
    final accepted = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            dialogContext,
            'toolbox.crypto.asymmetric.access_setup_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            dialogContext,
            !kIsWeb && Platform.isAndroid
                ? 'toolbox.crypto.asymmetric.android_auth_required'
                : available
                ? 'toolbox.crypto.asymmetric.access_setup_message'
                : 'toolbox.crypto.asymmetric.access_unavailable_message',
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(dialogContext, 'toolbox.crypto.common.cancel'),
            ),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                dialogContext,
                available
                    ? 'toolbox.crypto.asymmetric.access_enable_button'
                    : 'toolbox.crypto.common.continue',
              ),
            ),
          ),
        ],
      ),
    );
    asymmetricAccessDialogVisible = false;
    if (!mounted || accepted != true || capability == null) {
      return;
    }
    await _continueAsymmetricAccess(capability, completeOnboarding: true);
  }

  Future<void> _continueAsymmetricAccess(
    ToolboxAsymmetricKeyAuthenticationCapability capability, {
    bool completeOnboarding = false,
  }) async {
    switch (capability.availability) {
      case ToolboxAsymmetricKeyAuthenticationAvailability.available:
        await _authenticateAsymmetricAccess(
          completeOnboarding: completeOnboarding,
        );
        return;
      case ToolboxAsymmetricKeyAuthenticationAvailability.unavailable:
        if (!kIsWeb && Platform.isAndroid) {
          _setAsymmetricAccessFailure(
            'toolbox.crypto.asymmetric.android_auth_required',
          );
          return;
        }
        if (completeOnboarding) {
          await _completeAsymmetricAccessOnboarding();
        }
        await _unlockAsymmetricAccess(
          noticeKey: 'toolbox.crypto.asymmetric.access_unavailable_notice',
        );
        return;
      case ToolboxAsymmetricKeyAuthenticationAvailability.failed:
        _setAsymmetricAccessFailure(
          'toolbox.crypto.asymmetric.access_probe_failed',
        );
        return;
    }
  }

  Future<void> _authenticateAsymmetricAccess({
    required bool completeOnboarding,
  }) async {
    final epoch = ++asymmetricAccessEpoch;
    setState(() {
      asymmetricAccessStatus = AsymmetricAccessStatus.authenticating;
      asymmetricAccessError = null;
    });
    try {
      final outcome = await asymmetricAccessPromptGuard.authenticate(
        localizedReason: cryptoToolText(
          context,
          'toolbox.crypto.asymmetric.access_reason',
        ),
        accessEpoch: epoch,
        isAccessEpochValid: _asymmetricAcceptsAccessEpoch,
        // Setup and ordinary unlock deliberately share the guard's lifecycle
        // policy. Do not re-add a first-run override: it conflicts with the
        // high-risk boundary and makes the native result get discarded.
        // The policy marker records setup only; it never authorizes access.
      );
      if (!_asymmetricAcceptsAccessEpoch(epoch)) {
        return;
      }
      if (outcome != ToolboxAsymmetricKeyAuthenticationOutcome.authenticated) {
        _setAsymmetricAccessFailure(
          outcome == ToolboxAsymmetricKeyAuthenticationOutcome.rejected
              ? 'toolbox.crypto.asymmetric.access_rejected'
              : 'toolbox.crypto.asymmetric.access_cancelled',
        );
        return;
      }
      if (completeOnboarding) {
        await _completeAsymmetricAccessOnboarding();
        if (!_asymmetricAcceptsAccessEpoch(epoch)) {
          return;
        }
      }
      await _unlockAsymmetricAccess();
    } on Object {
      if (_asymmetricAcceptsAccessEpoch(epoch)) {
        _setAsymmetricAccessFailure(
          'toolbox.crypto.asymmetric.access_auth_failed',
        );
      }
    }
  }

  Future<void> _completeAsymmetricAccessOnboarding() async {
    await asymmetricAccessPolicyStore.markOnboardingComplete();
    if (!mounted) {
      return;
    }
    // This marker means only that first-run setup is durable. It is neither
    // proof of authentication nor a substitute for the prompt lifecycle
    // boundary; after an interrupted write, resume follows the unlock path.
    setState(() {
      asymmetricAccessSetupRequired = false;
    });
  }

  Future<void> _unlockAsymmetricAccess({String? noticeKey}) async {
    if (!mounted) {
      return;
    }
    setState(() {
      asymmetricAccessStatus = AsymmetricAccessStatus.unlocked;
      // _completeAsymmetricAccessOnboarding owns clearing the setup flag.
      // Unlock must follow an accepted authentication; do not clear setup
      // here as a way to conceal an invalidated native prompt.
      asymmetricAccessSetupRequired = false;
      asymmetricAccessError = null;
      asymmetricAccessNoticeKey = noticeKey;
    });
    await asymmetricReloadManagedKeys();
  }

  void _setAsymmetricAccessFailure(String messageKey) {
    if (!mounted) {
      return;
    }
    setState(() {
      asymmetricAccessStatus = AsymmetricAccessStatus.locked;
      asymmetricAccessError = messageKey;
    });
  }

  bool _asymmetricAcceptsAccessEpoch(int epoch) {
    return mounted && epoch == asymmetricAccessEpoch;
  }

  @override
  void asymmetricLockAccessForBoundary() {
    asymmetricAccessEpoch += 1;
    asymmetricExportSequence += 1;
    asymmetricPickerCoordinator.reset();
    if (!mounted) {
      return;
    }
    asymmetricClearSensitiveStateForBoundary();
    if (widget.bypassAccessGateForTesting) {
      return;
    }
    setState(() {
      asymmetricAccessStatus = AsymmetricAccessStatus.locked;
      asymmetricAccessError = null;
      asymmetricAccessNoticeKey = null;
    });
  }
}
