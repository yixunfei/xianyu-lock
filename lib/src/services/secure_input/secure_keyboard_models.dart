import 'secure_input_session.dart';

enum SecureKeyboardPage { digits, lowercase, uppercase, symbols }

/// The three keyboard page categories configurable by the user.
enum SecureKeyboardPageFamily { digits, letters, symbols }

extension SecureKeyboardPageFamilyLookup on SecureKeyboardPage {
  SecureKeyboardPageFamily get family => switch (this) {
    SecureKeyboardPage.digits => SecureKeyboardPageFamily.digits,
    SecureKeyboardPage.lowercase ||
    SecureKeyboardPage.uppercase => SecureKeyboardPageFamily.letters,
    SecureKeyboardPage.symbols => SecureKeyboardPageFamily.symbols,
  };
}

/// Non-empty set of page families that use side-channel keyboard layers.
///
/// A value object avoids mutable [Set] instances in security policy and gives
/// the protected store a small canonical bit mask to validate.
final class SecureKeyboardLayerScope {
  const SecureKeyboardLayerScope({
    required this.digits,
    required this.letters,
    required this.symbols,
  }) : assert(digits || letters || symbols);

  static const SecureKeyboardLayerScope digitsOnly = SecureKeyboardLayerScope(
    digits: true,
    letters: false,
    symbols: false,
  );
  static const SecureKeyboardLayerScope all = SecureKeyboardLayerScope(
    digits: true,
    letters: true,
    symbols: true,
  );

  final bool digits;
  final bool letters;
  final bool symbols;

  int get mask =>
      (digits ? 1 : 0) | (letters ? 1 << 1 : 0) | (symbols ? 1 << 2 : 0);

  bool get isValid => mask >= 1 && mask <= 7;

  bool get isSingleFamily => mask & (mask - 1) == 0;

  bool includes(SecureKeyboardPageFamily family) => switch (family) {
    SecureKeyboardPageFamily.digits => digits,
    SecureKeyboardPageFamily.letters => letters,
    SecureKeyboardPageFamily.symbols => symbols,
  };

  SecureKeyboardLayerScope withFamily(
    SecureKeyboardPageFamily family,
    bool included,
  ) {
    final nextDigits = family == SecureKeyboardPageFamily.digits
        ? included
        : digits;
    final nextLetters = family == SecureKeyboardPageFamily.letters
        ? included
        : letters;
    final nextSymbols = family == SecureKeyboardPageFamily.symbols
        ? included
        : symbols;
    if (!nextDigits && !nextLetters && !nextSymbols) {
      return this;
    }
    return SecureKeyboardLayerScope(
      digits: nextDigits,
      letters: nextLetters,
      symbols: nextSymbols,
    );
  }

  factory SecureKeyboardLayerScope.fromMask(int mask) {
    if (mask < 1 || mask > 7) {
      throw RangeError.range(mask, 1, 7, 'mask');
    }
    return SecureKeyboardLayerScope(
      digits: mask & 1 != 0,
      letters: mask & (1 << 1) != 0,
      symbols: mask & (1 << 2) != 0,
    );
  }

  @override
  bool operator ==(Object other) =>
      other is SecureKeyboardLayerScope && other.mask == mask;

  @override
  int get hashCode => mask.hashCode;
}

final class SecureKeyboardLayoutConfiguration {
  const SecureKeyboardLayoutConfiguration({
    required this.initialPage,
    required this.randomizeDigits,
    required this.randomizeLetters,
    required this.randomizeSymbols,
    this.layerCount = 1,
    this.layerScope = SecureKeyboardLayerScope.all,
  });

  final SecureKeyboardPage initialPage;
  final bool randomizeDigits;
  final bool randomizeLetters;
  final bool randomizeSymbols;
  final int layerCount;
  final SecureKeyboardLayerScope layerScope;

  SecureKeyboardLayoutConfiguration copyWith({
    SecureKeyboardPage? initialPage,
    bool? randomizeDigits,
    bool? randomizeLetters,
    bool? randomizeSymbols,
    int? layerCount,
    SecureKeyboardLayerScope? layerScope,
  }) => SecureKeyboardLayoutConfiguration(
    initialPage: initialPage ?? this.initialPage,
    randomizeDigits: randomizeDigits ?? this.randomizeDigits,
    randomizeLetters: randomizeLetters ?? this.randomizeLetters,
    randomizeSymbols: randomizeSymbols ?? this.randomizeSymbols,
    layerCount: layerCount ?? this.layerCount,
    layerScope: layerScope ?? this.layerScope,
  );

  bool randomizedFor(SecureKeyboardPage page) => switch (page) {
    SecureKeyboardPage.digits => randomizeDigits,
    SecureKeyboardPage.lowercase ||
    SecureKeyboardPage.uppercase => randomizeLetters,
    SecureKeyboardPage.symbols => randomizeSymbols,
  };

  int layerCountFor(SecureKeyboardPage page) =>
      layerCount > 1 && layerScope.includes(page.family) ? layerCount : 1;

  void validate() {
    if (layerCount < 1 || layerCount > 4) {
      throw RangeError.range(layerCount, 1, 4, 'layerCount');
    }
    if (!layerScope.isValid) {
      throw ArgumentError.value(
        layerScope,
        'layerScope',
        'must contain at least one page family',
      );
    }
    if (layerCount > 1) {
      for (final family in SecureKeyboardPageFamily.values) {
        final randomized = switch (family) {
          SecureKeyboardPageFamily.digits => randomizeDigits,
          SecureKeyboardPageFamily.letters => randomizeLetters,
          SecureKeyboardPageFamily.symbols => randomizeSymbols,
        };
        if (layerScope.includes(family) && !randomized) {
          throw ArgumentError('Every layered page family must be randomized.');
        }
      }
    }
  }
}

final class SecureKeyboardGlyph {
  const SecureKeyboardGlyph({required this.label, required this.token});

  final String label;
  final int token;
}

final class SecureKeyboardKey {
  const SecureKeyboardKey({
    required this.label,
    required this.token,
    this.layers = const <SecureKeyboardGlyph>[],
  });

  final String label;
  final int token;

  /// Side-channel layered presentation. Empty for the legacy single-glyph
  /// layout; otherwise one glyph per layer, ordered by canonical layer index.
  final List<SecureKeyboardGlyph> layers;

  bool get isSpace => layers.isEmpty && label == ' ';
}

abstract interface class SecureKeyboardMapping {
  SecureKeyboardPage get currentPage;

  List<SecureKeyboardKey> get keys;

  void activatePage(SecureKeyboardPage page);

  void refreshCurrentPage();

  void insertToken(int token);

  void dispose();
}

typedef SecureKeyboardMappingCreator = SecureKeyboardMapping Function({
  required SecureInputSession target,
  required SecureKeyboardLayoutConfiguration configuration,
});
