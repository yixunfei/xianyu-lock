/// Lightweight, dependency-free structural metrics for Dart source.
///
/// This is intentionally a lexical scanner instead of a full Dart analyzer.
/// Its supported declaration shapes and limitations are documented in
/// `scripts/architecture_limits.json`.
library;

enum DeclarationKind { type, function, method }

final class DartDeclaration {
  const DartDeclaration({
    required this.kind,
    required this.name,
    required this.startLine,
    required this.endLine,
    required this.baselineKey,
  });

  final DeclarationKind kind;
  final String name;
  final int startLine;
  final int endLine;
  final String baselineKey;

  int get lineCount => endLine - startLine + 1;

  String get label => switch (kind) {
    DeclarationKind.type => 'type $name',
    DeclarationKind.function => 'function $name',
    DeclarationKind.method => 'method $name',
  };
}

final class DependencyDirective {
  const DependencyDirective({required this.uri, required this.line});

  final String uri;
  final int line;
}

final class DartStructure {
  const DartStructure({
    required this.declarations,
    required this.dependencies,
    required this.partUris,
    required this.partOfUri,
  });

  final List<DartDeclaration> declarations;
  final List<DependencyDirective> dependencies;
  final List<String> partUris;
  final String? partOfUri;
}

final class DartStructureScanner {
  DartStructureScanner(this.source);

  final String source;

  DartStructure scan() {
    final tokens = _DartLexer(source).tokenize();
    final delimiters = _DelimiterIndex.build(tokens);
    final types = _findTypes(tokens, delimiters);
    final declarations = <_RawDeclaration>[
      ...types.values.map((type) => type.declaration),
      ..._findCallables(tokens, delimiters, types),
    ];
    declarations.sort(
      (left, right) => left.startLine.compareTo(right.startLine),
    );
    final keyed = _assignBaselineKeys(declarations);
    final directives = _scanDirectives(tokens, delimiters);
    return DartStructure(
      declarations: keyed,
      dependencies: directives.dependencies,
      partUris: directives.partUris,
      partOfUri: directives.partOfUri,
    );
  }

  Map<int, _TypeBody> _findTypes(
    List<_Token> tokens,
    _DelimiterIndex delimiters,
  ) {
    final result = <int, _TypeBody>{};
    for (var index = 0; index < tokens.length; index += 1) {
      if (tokens[index].lexeme != '{' ||
          delimiters.braceDepthBefore[index] != 0 ||
          delimiters.parenDepthBefore[index] != 0) {
        continue;
      }
      final close = delimiters.matchingBrace[index];
      if (close == null) {
        continue;
      }
      final start = _findHeaderStart(tokens, delimiters, index, 0);
      final typeName = _parseTypeName(tokens, start, index);
      if (typeName == null) {
        continue;
      }
      result[index] = _TypeBody(
        name: typeName,
        declaration: _RawDeclaration(
          kind: DeclarationKind.type,
          name: typeName,
          startLine: tokens[start].line,
          endLine: tokens[close].line,
        ),
      );
    }
    return result;
  }

  Iterable<_RawDeclaration> _findCallables(
    List<_Token> tokens,
    _DelimiterIndex delimiters,
    Map<int, _TypeBody> types,
  ) sync* {
    for (var index = 0; index < tokens.length; index += 1) {
      if (tokens[index].lexeme != '{' ||
          delimiters.parenDepthBefore[index] != 0 ||
          types.containsKey(index)) {
        continue;
      }
      final depth = delimiters.braceDepthBefore[index];
      final parent = delimiters.parentBrace[index];
      final owner = depth == 1 && parent != null ? types[parent]?.name : null;
      if (depth != 0 && owner == null) {
        continue;
      }
      final close = delimiters.matchingBrace[index];
      if (close == null) {
        continue;
      }
      final start = _findHeaderStart(tokens, delimiters, index, depth);
      final name = _parseCallableName(tokens, delimiters, start, index, owner);
      if (name == null) {
        continue;
      }
      final qualifiedName = owner == null ? name : '$owner.$name';
      yield _RawDeclaration(
        kind: owner == null ? DeclarationKind.function : DeclarationKind.method,
        name: qualifiedName,
        startLine: tokens[start].line,
        endLine: tokens[close].line,
      );
    }
  }
}

final class _DartLexer {
  _DartLexer(this.source);

  final String source;
  final List<_Token> _tokens = [];
  var _offset = 0;
  var _line = 1;

  List<_Token> tokenize() {
    while (_offset < source.length) {
      final code = source.codeUnitAt(_offset);
      if (_isWhitespace(code)) {
        _consumeWhitespace();
      } else if (_startsWith('//')) {
        _consumeLineComment();
      } else if (_startsWith('/*')) {
        _consumeBlockComment();
      } else if (_isStringStart()) {
        _consumeString();
      } else if (_isIdentifierStart(code)) {
        _consumeIdentifier();
      } else {
        _tokens.add(_Token(String.fromCharCode(code), _line, false));
        _offset += 1;
      }
    }
    return _tokens;
  }

  void _consumeWhitespace() {
    while (_offset < source.length &&
        _isWhitespace(source.codeUnitAt(_offset))) {
      if (source.codeUnitAt(_offset) == 10) {
        _line += 1;
      }
      _offset += 1;
    }
  }

  void _consumeLineComment() {
    while (_offset < source.length && source.codeUnitAt(_offset) != 10) {
      _offset += 1;
    }
  }

  void _consumeBlockComment() {
    var nesting = 0;
    while (_offset < source.length) {
      if (_startsWith('/*')) {
        nesting += 1;
        _offset += 2;
      } else if (_startsWith('*/')) {
        nesting -= 1;
        _offset += 2;
        if (nesting == 0) {
          return;
        }
      } else {
        if (source.codeUnitAt(_offset) == 10) {
          _line += 1;
        }
        _offset += 1;
      }
    }
  }

  void _consumeIdentifier() {
    final start = _offset;
    while (_offset < source.length &&
        _isIdentifierPart(source.codeUnitAt(_offset))) {
      _offset += 1;
    }
    _tokens.add(_Token(source.substring(start, _offset), _line, false));
  }

  void _consumeString() {
    final startLine = _line;
    final isRaw = _rawStringPrefixLength() == 1;
    if (isRaw) {
      _offset += 1;
    }
    final quote = source.codeUnitAt(_offset);
    final triple =
        _offset + 2 < source.length &&
        source.codeUnitAt(_offset + 1) == quote &&
        source.codeUnitAt(_offset + 2) == quote;
    _offset += triple ? 3 : 1;
    final contentStart = _offset;
    while (_offset < source.length) {
      if (!isRaw && source.codeUnitAt(_offset) == 92) {
        _offset += _offset + 1 < source.length ? 2 : 1;
        continue;
      }
      if (_isClosingQuote(quote, triple)) {
        final value = source.substring(contentStart, _offset);
        _offset += triple ? 3 : 1;
        _tokens.add(_Token(value, startLine, true));
        return;
      }
      if (source.codeUnitAt(_offset) == 10) {
        _line += 1;
      }
      _offset += 1;
    }
    _tokens.add(_Token(source.substring(contentStart), startLine, true));
  }

  bool _isStringStart() {
    final prefix = _rawStringPrefixLength();
    final quoteOffset = _offset + prefix;
    if (quoteOffset >= source.length) {
      return false;
    }
    final code = source.codeUnitAt(quoteOffset);
    return code == 34 || code == 39;
  }

  int _rawStringPrefixLength() {
    if (_offset + 1 >= source.length) {
      return 0;
    }
    final code = source.codeUnitAt(_offset);
    final next = source.codeUnitAt(_offset + 1);
    return (code == 114 || code == 82) && (next == 34 || next == 39) ? 1 : 0;
  }

  bool _isClosingQuote(int quote, bool triple) {
    if (source.codeUnitAt(_offset) != quote) {
      return false;
    }
    return !triple ||
        (_offset + 2 < source.length &&
            source.codeUnitAt(_offset + 1) == quote &&
            source.codeUnitAt(_offset + 2) == quote);
  }

  bool _startsWith(String value) => source.startsWith(value, _offset);
}

final class _DelimiterIndex {
  const _DelimiterIndex({
    required this.matchingBrace,
    required this.matchingParen,
    required this.braceDepthBefore,
    required this.parenDepthBefore,
    required this.parentBrace,
  });

  factory _DelimiterIndex.build(List<_Token> tokens) {
    final braces = <int>[];
    final parens = <int>[];
    final matchingBrace = <int, int>{};
    final matchingParen = <int, int>{};
    final braceDepth = List<int>.filled(tokens.length, 0);
    final parenDepth = List<int>.filled(tokens.length, 0);
    final parentBrace = <int, int?>{};
    for (var index = 0; index < tokens.length; index += 1) {
      braceDepth[index] = braces.length;
      parenDepth[index] = parens.length;
      final token = tokens[index].lexeme;
      if (token == '{') {
        parentBrace[index] = braces.isEmpty ? null : braces.last;
        braces.add(index);
      } else if (token == '}' && braces.isNotEmpty) {
        final open = braces.removeLast();
        matchingBrace[open] = index;
        matchingBrace[index] = open;
      } else if (token == '(') {
        parens.add(index);
      } else if (token == ')' && parens.isNotEmpty) {
        final open = parens.removeLast();
        matchingParen[open] = index;
        matchingParen[index] = open;
      }
    }
    return _DelimiterIndex(
      matchingBrace: matchingBrace,
      matchingParen: matchingParen,
      braceDepthBefore: braceDepth,
      parenDepthBefore: parenDepth,
      parentBrace: parentBrace,
    );
  }

  final Map<int, int> matchingBrace;
  final Map<int, int> matchingParen;
  final List<int> braceDepthBefore;
  final List<int> parenDepthBefore;
  final Map<int, int?> parentBrace;
}

final class _Token {
  const _Token(this.lexeme, this.line, this.isString);

  final String lexeme;
  final int line;
  final bool isString;
}

final class _RawDeclaration {
  const _RawDeclaration({
    required this.kind,
    required this.name,
    required this.startLine,
    required this.endLine,
  });

  final DeclarationKind kind;
  final String name;
  final int startLine;
  final int endLine;
}

final class _TypeBody {
  const _TypeBody({required this.name, required this.declaration});

  final String name;
  final _RawDeclaration declaration;
}

final class _DirectiveResult {
  const _DirectiveResult({
    required this.dependencies,
    required this.partUris,
    required this.partOfUri,
  });

  final List<DependencyDirective> dependencies;
  final List<String> partUris;
  final String? partOfUri;
}

List<DartDeclaration> _assignBaselineKeys(List<_RawDeclaration> declarations) {
  final occurrences = <String, int>{};
  return declarations
      .map((declaration) {
        final prefix = switch (declaration.kind) {
          DeclarationKind.type => 'type',
          DeclarationKind.function => 'function',
          DeclarationKind.method => 'method',
        };
        final base = '$prefix:${declaration.name}';
        final ordinal = (occurrences[base] ?? 0) + 1;
        occurrences[base] = ordinal;
        final key = ordinal == 1 ? base : '$base#$ordinal';
        return DartDeclaration(
          kind: declaration.kind,
          name: declaration.name,
          startLine: declaration.startLine,
          endLine: declaration.endLine,
          baselineKey: key,
        );
      })
      .toList(growable: false);
}

int _findHeaderStart(
  List<_Token> tokens,
  _DelimiterIndex delimiters,
  int openIndex,
  int depth,
) {
  for (var index = openIndex - 1; index >= 0; index -= 1) {
    final token = tokens[index].lexeme;
    final atDepth =
        delimiters.braceDepthBefore[index] == depth &&
        delimiters.parenDepthBefore[index] == 0;
    if (atDepth && token == ';') {
      return index + 1;
    }
    final closesAtDepth =
        token == '}' &&
        delimiters.braceDepthBefore[index] == depth + 1 &&
        delimiters.parenDepthBefore[index] == 0;
    if (closesAtDepth) {
      return index + 1;
    }
    if (depth > 0 &&
        token == '{' &&
        delimiters.braceDepthBefore[index] == depth - 1) {
      return index + 1;
    }
  }
  return 0;
}

String? _parseTypeName(List<_Token> tokens, int start, int end) {
  for (var index = start; index < end; index += 1) {
    final token = tokens[index].lexeme;
    if (token == 'mixin' &&
        index + 1 < end &&
        tokens[index + 1].lexeme == 'class') {
      return _nextIdentifier(tokens, index + 2, end);
    }
    if (token == 'class' || token == 'mixin' || token == 'enum') {
      return _nextIdentifier(tokens, index + 1, end);
    }
    if (token == 'extension') {
      var nameIndex = index + 1;
      if (nameIndex < end && tokens[nameIndex].lexeme == 'type') {
        nameIndex += 1;
      }
      final candidate = _nextIdentifier(tokens, nameIndex, end);
      if (candidate == 'on') {
        return '<unnamed-extension>';
      }
      return candidate ?? '<unnamed-extension>';
    }
  }
  return null;
}

String? _parseCallableName(
  List<_Token> tokens,
  _DelimiterIndex delimiters,
  int start,
  int bodyOpen,
  String? owner,
) {
  final effectiveStart = _skipMetadata(tokens, delimiters, start, bodyOpen);
  if (effectiveStart >= bodyOpen ||
      _containsArrow(tokens, effectiveStart, bodyOpen)) {
    return null;
  }
  final getter = _getterName(tokens, effectiveStart, bodyOpen);
  if (getter != null) {
    return getter;
  }
  for (var index = effectiveStart; index < bodyOpen; index += 1) {
    if (tokens[index].lexeme != '(' ||
        delimiters.parenDepthBefore[index] != 0) {
      continue;
    }
    final name = _nameBeforeParameters(tokens, effectiveStart, index, owner);
    if (name == null) {
      continue;
    }
    final close = delimiters.matchingParen[index];
    if (close == null || close >= bodyOpen) {
      continue;
    }
    if (_isConstructorName(name, owner) ||
        _hasCallableTail(tokens, close + 1, bodyOpen)) {
      return name;
    }
  }
  return null;
}

int _skipMetadata(
  List<_Token> tokens,
  _DelimiterIndex delimiters,
  int start,
  int end,
) {
  var index = start;
  while (index < end && tokens[index].lexeme == '@') {
    index += 1;
    while (index < end &&
        (_isIdentifier(tokens[index].lexeme) || tokens[index].lexeme == '.')) {
      index += 1;
    }
    if (index < end && tokens[index].lexeme == '(') {
      index = (delimiters.matchingParen[index] ?? index) + 1;
    }
  }
  return index;
}

String? _getterName(List<_Token> tokens, int start, int end) {
  for (var index = start; index + 1 < end; index += 1) {
    if (tokens[index].lexeme == 'get' &&
        _isIdentifier(tokens[index + 1].lexeme)) {
      return tokens[index + 1].lexeme;
    }
  }
  return null;
}

String? _nameBeforeParameters(
  List<_Token> tokens,
  int start,
  int openParen,
  String? owner,
) {
  if (openParen <= start) {
    return null;
  }
  final previous = tokens[openParen - 1].lexeme;
  if (_isIdentifier(previous)) {
    if (_hasAssignmentBefore(tokens, start, openParen)) {
      return null;
    }
    if (owner != null &&
        openParen >= start + 3 &&
        tokens[openParen - 2].lexeme == '.' &&
        tokens[openParen - 3].lexeme == owner) {
      return '$owner.$previous';
    }
    return previous;
  }
  if (previous == '>') {
    final genericName = _nameBeforeTypeParameters(tokens, start, openParen);
    if (genericName != null &&
        !_hasAssignmentBefore(tokens, start, openParen)) {
      return genericName;
    }
  }
  final operatorIndex = _lastIndexOf(tokens, 'operator', start, openParen);
  if (operatorIndex >= 0) {
    final suffix = tokens
        .sublist(operatorIndex + 1, openParen)
        .map((token) => token.lexeme)
        .join();
    return suffix.isEmpty ? null : 'operator$suffix';
  }
  return null;
}

String? _nameBeforeTypeParameters(
  List<_Token> tokens,
  int start,
  int openParen,
) {
  var depth = 0;
  for (var index = openParen - 1; index >= start; index -= 1) {
    final token = tokens[index].lexeme;
    if (token == '>') {
      depth += 1;
    } else if (token == '<') {
      depth -= 1;
      if (depth == 0 && index > start) {
        final candidate = tokens[index - 1].lexeme;
        return _isIdentifier(candidate) ? candidate : null;
      }
    }
  }
  return null;
}

bool _isConstructorName(String name, String? owner) {
  return owner != null && (name == owner || name.startsWith('$owner.'));
}

bool _hasCallableTail(List<_Token> tokens, int start, int end) {
  const allowed = {'async', 'sync', '*'};
  for (var index = start; index < end; index += 1) {
    if (!allowed.contains(tokens[index].lexeme)) {
      return false;
    }
  }
  return true;
}

bool _hasAssignmentBefore(List<_Token> tokens, int start, int end) {
  for (var index = start; index < end; index += 1) {
    if (tokens[index].lexeme == '=') {
      return true;
    }
  }
  return false;
}

bool _containsArrow(List<_Token> tokens, int start, int end) {
  for (var index = start; index + 1 < end; index += 1) {
    if (tokens[index].lexeme == '=' && tokens[index + 1].lexeme == '>') {
      return true;
    }
  }
  return false;
}

int _lastIndexOf(List<_Token> tokens, String value, int start, int end) {
  for (var index = end - 1; index >= start; index -= 1) {
    if (tokens[index].lexeme == value) {
      return index;
    }
  }
  return -1;
}

String? _nextIdentifier(List<_Token> tokens, int start, int end) {
  for (var index = start; index < end; index += 1) {
    if (_isIdentifier(tokens[index].lexeme)) {
      return tokens[index].lexeme;
    }
  }
  return null;
}

_DirectiveResult _scanDirectives(
  List<_Token> tokens,
  _DelimiterIndex delimiters,
) {
  final dependencies = <DependencyDirective>[];
  final parts = <String>[];
  String? partOf;
  for (var index = 0; index < tokens.length; index += 1) {
    if (delimiters.braceDepthBefore[index] != 0) {
      continue;
    }
    final keyword = tokens[index].lexeme;
    if (keyword != 'import' && keyword != 'export' && keyword != 'part') {
      continue;
    }
    final end = _directiveEnd(tokens, index + 1);
    if (keyword == 'part' &&
        index + 1 < end &&
        tokens[index + 1].lexeme == 'of') {
      partOf = _firstString(tokens, index + 2, end);
    } else {
      for (var uriIndex = index + 1; uriIndex < end; uriIndex += 1) {
        final token = tokens[uriIndex];
        if (!token.isString) {
          continue;
        }
        if (keyword == 'part') {
          parts.add(token.lexeme);
        } else {
          dependencies.add(
            DependencyDirective(uri: token.lexeme, line: tokens[index].line),
          );
        }
      }
    }
    index = end;
  }
  return _DirectiveResult(
    dependencies: dependencies,
    partUris: parts,
    partOfUri: partOf,
  );
}

int _directiveEnd(List<_Token> tokens, int start) {
  for (var index = start; index < tokens.length; index += 1) {
    if (tokens[index].lexeme == ';') {
      return index;
    }
  }
  return tokens.length;
}

String? _firstString(List<_Token> tokens, int start, int end) {
  for (var index = start; index < end; index += 1) {
    if (tokens[index].isString) {
      return tokens[index].lexeme;
    }
  }
  return null;
}

bool _isWhitespace(int code) =>
    code == 9 || code == 10 || code == 13 || code == 32;

bool _isIdentifierStart(int code) =>
    (code >= 65 && code <= 90) ||
    (code >= 97 && code <= 122) ||
    code == 95 ||
    code == 36;

bool _isIdentifierPart(int code) =>
    _isIdentifierStart(code) || (code >= 48 && code <= 57);

bool _isIdentifier(String value) =>
    value.isNotEmpty &&
    _isIdentifierStart(value.codeUnitAt(0)) &&
    value.codeUnits.skip(1).every(_isIdentifierPart);
