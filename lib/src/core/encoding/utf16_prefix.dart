/// Returns a prefix within a UTF-16 budget without splitting a surrogate pair.
String utf16Prefix(String text, int maxUnits) {
  if (maxUnits <= 0) return '';
  if (text.length <= maxUnits) return text;
  final last = text.codeUnitAt(maxUnits - 1);
  final end = last >= 0xd800 && last <= 0xdbff ? maxUnits - 1 : maxUnits;
  return text.substring(0, end);
}
