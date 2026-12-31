bool publicSpaceMatchesInitialUrl(
  Uri uri, {
  required String host,
  required int pathSegments,
  bool allowSubdomains = false,
  bool allowQuery = false,
}) {
  final normalizedHost = uri.host.toLowerCase();
  final hostMatches =
      normalizedHost == host ||
      (allowSubdomains && normalizedHost.endsWith('.$host'));
  return hostMatches &&
      publicSpaceIsSafeHttpsUri(uri, allowQuery: allowQuery) &&
      uri.pathSegments.length == pathSegments &&
      uri.pathSegments.every(_isSafePathSegment);
}

bool publicSpaceIsSafeHttpsUri(Uri uri, {required bool allowQuery}) {
  return uri.scheme == 'https' &&
      uri.host.isNotEmpty &&
      uri.userInfo.isEmpty &&
      !uri.hasPort &&
      uri.fragment.isEmpty &&
      (allowQuery || uri.query.isEmpty) &&
      uri.path.isNotEmpty &&
      uri.path != '/' &&
      uri.pathSegments.every(_isSafePathSegment);
}

bool publicSpaceHostMatches(
  String candidate,
  String expected, {
  bool allowSubdomains = false,
}) {
  final normalized = candidate.toLowerCase();
  return normalized == expected ||
      (allowSubdomains && normalized.endsWith('.$expected'));
}

bool _isSafePathSegment(String segment) {
  if (segment.isEmpty ||
      segment == '.' ||
      segment == '..' ||
      segment.length > 255) {
    return false;
  }
  for (var index = 0; index < segment.length; index += 1) {
    final unit = segment.codeUnitAt(index);
    if (unit < 0x20 || unit == 0x7f) {
      return false;
    }
  }
  return true;
}
