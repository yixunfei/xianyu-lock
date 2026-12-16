import 'veracrypt_page_dependencies.dart';

void closeVeraCryptSessionBestEffort(
  ToolboxVeraCryptUnlockedSession session, {
  required String reason,
}) {
  final trace = ToolboxVeraCryptManagementDiagnostics.app().start(
    'background_session_close',
    data: <String, Object?>{'reason': reason},
  );
  unawaited(
    session.close().then<void>(
      (_) => trace.completed(),
      onError: (Object error, StackTrace _) {
        trace.failed('session_close', error);
      },
    ),
  );
}
