import 'hash_check_page_dependencies.dart';

Future<PlatformFile?> pickHashCheckPlatformFile() async {
  final result = await FilePicker.pickFiles(
    lockParentWindow: true,
    allowMultiple: false,
    type: FileType.any,
    withData: false,
    withReadStream: true,
  );
  if (result == null || result.files.isEmpty) {
    return null;
  }
  return result.files.first;
}
