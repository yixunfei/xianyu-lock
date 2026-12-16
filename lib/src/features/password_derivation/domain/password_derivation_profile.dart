import 'dart:convert';

/// Public reproducibility data only. Never contains passwords or factor bytes.
final class PasswordDerivationProfile {
  PasswordDerivationProfile({
    required this.salt,
    this.purpose = '',
    this.account = '',
    this.revision = 1,
    this.length = 32,
    this.alphabet = defaultAlphabet,
    this.requiredClasses = 15,
    List<int> stages = const [0, 2],
    this.useMaster = false,
    this.useBiometric = false,
    this.memoryKib = 65536,
    this.iterations = 3,
    this.parallelism = 4,
  }) : stages = List<int>.unmodifiable(stages);

  static const defaultAlphabet =
      'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%&*+-=?@^_~';
  static const maximumBatch = 20;
  static const maximumConfigBytes = 16384;
  static const _keys = {
    'version',
    'salt',
    'purpose',
    'account',
    'revision',
    'length',
    'alphabet',
    'requiredClasses',
    'stages',
    'useMaster',
    'useBiometric',
    'kdf',
  };
  final String salt;
  final String purpose;
  final String account;
  final int revision;
  final int length;
  final String alphabet;
  final int requiredClasses;
  final List<int> stages;
  final bool useMaster;
  final bool useBiometric;
  final int memoryKib;
  final int iterations;
  final int parallelism;

  factory PasswordDerivationProfile.decode(String text) {
    if (text.length > maximumConfigBytes ||
        utf8.encode(text).length > maximumConfigBytes) {
      throw const FormatException('Derivation profile is too large.');
    }
    try {
      final map = jsonDecode(text) as Map<String, dynamic>;
      final kdf = map['kdf'] as Map<String, dynamic>;
      if (map.length != _keys.length ||
          !map.keys.every(_keys.contains) ||
          map['version'] != 1 ||
          kdf.length != 3 ||
          !kdf.keys.every(
            {'memoryKib', 'iterations', 'parallelism'}.contains,
          )) {
        throw const FormatException('Invalid derivation profile.');
      }
      final profile = PasswordDerivationProfile(
        salt: map['salt'] as String,
        purpose: map['purpose'] as String,
        account: map['account'] as String,
        revision: map['revision'] as int,
        length: map['length'] as int,
        alphabet: map['alphabet'] as String,
        requiredClasses: map['requiredClasses'] as int,
        stages: (map['stages'] as List).cast<int>(),
        useMaster: map['useMaster'] as bool,
        useBiometric: map['useBiometric'] as bool,
        memoryKib: kdf['memoryKib'] as int,
        iterations: kdf['iterations'] as int,
        parallelism: kdf['parallelism'] as int,
      );
      profile.validate();
      return profile;
    } on TypeError {
      throw const FormatException('Invalid derivation profile.');
    }
  }

  void validate() {
    final saltBytes = base64Url.decode(base64Url.normalize(salt));
    final chars = alphabet.runes.toList(growable: false);
    final valid =
        saltBytes.length == 32 &&
        base64Url.encode(saltBytes).replaceAll('=', '') == salt &&
        purpose.trim().isNotEmpty &&
        utf8.encode(purpose).length <= 256 &&
        utf8.encode(account).length <= 256 &&
        revision >= 1 &&
        revision <= 0xffffffff &&
        length >= 16 &&
        length <= 128 &&
        requiredClasses >= 0 &&
        requiredClasses <= 15 &&
        stages.isNotEmpty &&
        stages.length <= 7 &&
        stages.toSet().length == stages.length &&
        stages.every({0, 2, 3, 4, 5, 6, 7}.contains) &&
        memoryKib >= 65536 &&
        memoryKib <= 262144 &&
        memoryKib % 1024 == 0 &&
        iterations >= 3 &&
        iterations <= 6 &&
        parallelism >= 1 &&
        parallelism <= 4 &&
        chars.length >= 2 &&
        chars.length <= 256 &&
        chars.toSet().length == chars.length &&
        utf8.encode(alphabet).length <= 1024 &&
        !chars.any(
          (c) => c < 32 || c >= 127 && c <= 159 || c >= 0xd800 && c <= 0xdfff,
        );
    if (!valid ||
        !_validClasses(chars) ||
        !_validUtf16(alphabet) ||
        !_validUtf16(purpose) ||
        !_validUtf16(account)) {
      throw const FormatException('Invalid derivation profile.');
    }
  }

  bool _validClasses(List<int> chars) {
    var present = 0;
    for (final c in chars) {
      present |= c >= 97 && c <= 122
          ? 1
          : c >= 65 && c <= 90
          ? 2
          : c >= 48 && c <= 57
          ? 4
          : 8;
    }
    return present & requiredClasses == requiredClasses;
  }

  static bool _validUtf16(String text) {
    final units = text.codeUnits;
    for (var i = 0; i < units.length; i++) {
      if (units[i] >= 0xd800 && units[i] <= 0xdbff) {
        if (++i >= units.length || units[i] < 0xdc00 || units[i] > 0xdfff) {
          return false;
        }
      } else if (units[i] >= 0xdc00 && units[i] <= 0xdfff) {
        return false;
      }
    }
    return true;
  }

  Map<String, Object> toJson() => {
    'version': 1,
    'salt': salt,
    'purpose': purpose,
    'account': account,
    'revision': revision,
    'length': length,
    'alphabet': alphabet,
    'requiredClasses': requiredClasses,
    'stages': stages,
    'useMaster': useMaster,
    'useBiometric': useBiometric,
    'kdf': {
      'memoryKib': memoryKib,
      'iterations': iterations,
      'parallelism': parallelism,
    },
  };

  String encode() {
    validate();
    return jsonEncode(toJson());
  }
}
