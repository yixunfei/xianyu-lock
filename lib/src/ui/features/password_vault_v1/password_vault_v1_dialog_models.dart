import '../../../services/password_vault_v1/password_vault_v1_native.dart';
import '../../shared/managed_asymmetric_key_selector.dart';

enum PasswordVaultV1KdfPreset { standard, strong, extreme, custom }

extension PasswordVaultV1KdfPresetParameters on PasswordVaultV1KdfPreset {
  PasswordVaultV1KdfParameters? get parameters => switch (this) {
    PasswordVaultV1KdfPreset.standard => PasswordVaultV1KdfParameters.standard,
    PasswordVaultV1KdfPreset.strong => const PasswordVaultV1KdfParameters(
      memoryKib: 128 * 1024,
      iterations: 4,
      parallelism: 1,
    ),
    PasswordVaultV1KdfPreset.extreme => const PasswordVaultV1KdfParameters(
      memoryKib: 256 * 1024,
      iterations: 5,
      parallelism: 2,
    ),
    PasswordVaultV1KdfPreset.custom => null,
  };
}

final class PasswordVaultV1CreateDraft {
  const PasswordVaultV1CreateDraft({
    required this.displayName,
    required this.hint,
    required this.createDecoyView,
    required this.kdf,
    required this.cryptoSuite,
    required this.enableBiometricUnlock,
    this.initialShareRecipient,
  });

  final String displayName;
  final String hint;
  final bool createDecoyView;
  final PasswordVaultV1KdfParameters kdf;
  final PasswordVaultV1CryptoSuite cryptoSuite;
  final bool enableBiometricUnlock;
  final ToolboxManagedAsymmetricKeySelection? initialShareRecipient;
}

final class PasswordVaultV1RecordDraft {
  const PasswordVaultV1RecordDraft({
    required this.title,
    required this.username,
    required this.url,
    required this.hint,
    required this.notes,
    required this.replaceSecret,
    required this.generateSecret,
    required this.generatedSecretLength,
    this.saveAndContinue = false,
  });

  final PasswordVaultV1RecordFieldDraft title;
  final PasswordVaultV1RecordFieldDraft username;
  final PasswordVaultV1RecordFieldDraft url;
  final PasswordVaultV1RecordFieldDraft hint;
  final PasswordVaultV1RecordFieldDraft notes;
  final bool replaceSecret;
  final bool generateSecret;
  final int generatedSecretLength;
  final bool saveAndContinue;

  bool get replaceTitle => title.replace;

  bool get replaceUsername => username.replace;

  bool get replaceUrl => url.replace;

  bool get replaceHint => hint.replace;

  bool get replaceNotes => notes.replace;
}

final class PasswordVaultV1RecordFieldDraft {
  const PasswordVaultV1RecordFieldDraft({
    required this.replace,
    required this.value,
  });

  const PasswordVaultV1RecordFieldDraft.unchanged()
    : replace = false,
      value = '';

  final bool replace;
  final String value;
}
