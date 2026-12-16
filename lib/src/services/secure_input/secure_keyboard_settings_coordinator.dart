import 'secure_keyboard_policy.dart';
import 'secure_keyboard_rule_store.dart';

typedef SecureKeyboardPublicPolicyWriter = Future<bool> Function(
  SecureKeyboardPolicy policy,
);

final class SecureKeyboardProtectionLoad {
  const SecureKeyboardProtectionLoad({
    required this.rule,
    required this.layerScope,
    required this.readFailed,
  });

  final SecureKeyboardProtectedRule? rule;
  final SecureKeyboardProtectedLayerScope? layerScope;
  final bool readFailed;
}

final class SecureKeyboardPolicyUpdate {
  const SecureKeyboardPolicyUpdate({required this.policy, required this.saved});

  final SecureKeyboardPolicy policy;
  final bool saved;
}

final class SecureKeyboardSettingsCoordinator {
  SecureKeyboardSettingsCoordinator(this._ruleStore);

  final SecureKeyboardRuleStore _ruleStore;

  Future<SecureKeyboardProtectionLoad> readProtection() async {
    try {
      final rule = await _ruleStore.read();
      final layerScope = await _ruleStore.readLayerScope();
      final inconsistent =
          (rule == null) != (layerScope == null) ||
          rule != null && layerScope!.revision != rule.revision;
      return SecureKeyboardProtectionLoad(
        rule: rule,
        layerScope: layerScope,
        readFailed: inconsistent,
      );
    } on Object {
      return const SecureKeyboardProtectionLoad(
        rule: null,
        layerScope: null,
        readFailed: true,
      );
    }
  }

  Future<SecureKeyboardPolicyUpdate> updateSideChannel({
    required SecureKeyboardPolicy currentPolicy,
    required SecureKeyboardSideChannelConfig requested,
    required SecureKeyboardPublicPolicyWriter writePublicPolicy,
  }) async {
    final current = currentPolicy.sideChannel;
    var prepared = _withNextRuleRevision(current, requested);
    if (prepared == null) {
      return SecureKeyboardPolicyUpdate(policy: currentPolicy, saved: false);
    }
    final calibrationProfileChanged = !current.hasSameCalibrationProfile(
      prepared,
    );
    if (calibrationProfileChanged) {
      prepared = prepared.copyWith(enabled: false, calibrationPassed: false);
    }
    var next = currentPolicy.copyWith(sideChannel: prepared);
    if (prepared.enabled && !current.enabled) {
      next = _applyRandomizationFloor(next);
    }
    next = next.sanitize();
    if (next == currentPolicy) {
      return SecureKeyboardPolicyUpdate(policy: currentPolicy, saved: true);
    }
    try {
      await _ruleStore.write(next.sideChannel.protectedRule);
      await _ruleStore.writeLayerScope(next.sideChannel.protectedLayerScope);
    } on Object {
      await _restoreProtection(current);
      return SecureKeyboardPolicyUpdate(policy: currentPolicy, saved: false);
    }
    if (await writePublicPolicy(next)) {
      return SecureKeyboardPolicyUpdate(policy: next, saved: true);
    }
    await _restoreProtection(current);
    await writePublicPolicy(currentPolicy);
    return SecureKeyboardPolicyUpdate(policy: currentPolicy, saved: false);
  }

  Future<void> deleteProtection() async {
    await _ruleStore.deleteLayerScope();
    await _ruleStore.delete();
  }

  SecureKeyboardSideChannelConfig? _withNextRuleRevision(
    SecureKeyboardSideChannelConfig current,
    SecureKeyboardSideChannelConfig requested,
  ) {
    final revisionBoundProfileChanged =
        current.layerScope != requested.layerScope ||
        !current.hasSameCalibrationProfile(requested);
    if (!revisionBoundProfileChanged && current.ruleRevision >= 1) {
      return requested.copyWith(ruleRevision: current.ruleRevision);
    }
    if (current.ruleRevision >= 0x1fffffffffffff) {
      return null;
    }
    return requested.copyWith(ruleRevision: current.ruleRevision + 1);
  }

  SecureKeyboardPolicy _applyRandomizationFloor(SecureKeyboardPolicy policy) {
    final scope = policy.sideChannel.layerScope;
    return policy.copyWith(
      digits: scope.digits
          ? SecureKeyboardRandomizationMode.perCharacter
          : policy.digits,
      letters:
          scope.letters && policy.letters == SecureKeyboardRandomizationMode.off
          ? SecureKeyboardRandomizationMode.perSession
          : policy.letters,
      symbols:
          scope.symbols && policy.symbols == SecureKeyboardRandomizationMode.off
          ? SecureKeyboardRandomizationMode.perSession
          : policy.symbols,
    );
  }

  Future<void> _restoreProtection(
    SecureKeyboardSideChannelConfig previous,
  ) async {
    try {
      if (previous.ruleRevision > 0) {
        await _ruleStore.writeLayerScope(previous.protectedLayerScope);
        await _ruleStore.write(previous.protectedRule);
      } else {
        await _ruleStore.deleteLayerScope();
        await _ruleStore.delete();
      }
    } on Object {
      // A public/protected mismatch disables the layered mode on next load.
    }
  }
}
