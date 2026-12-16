import 'package:file_picker/file_picker.dart';

/// Picker arguments for a supported static steganography image carrier.
final class SteganographyImagePickerPolicy {
  const SteganographyImagePickerPolicy({
    required this.type,
    required this.allowedExtensions,
  });

  final FileType type;
  final List<String>? allowedExtensions;
}

const List<String> steganographyImagePickerExtensions = <String>[
  'png',
  'jpg',
  'jpeg',
  'webp',
  'gif',
];

/// Uses Android's Storage Access Framework instead of the gallery ACTION_PICK.
///
/// `file_picker` maps [FileType.image] to ACTION_PICK on Android. Android 16
/// can return from that external activity without a reliably adoptable file
/// result for this page's resumed-and-focused provider boundary. A custom
/// filter maps to ACTION_OPEN_DOCUMENT and keeps the result on the same SAF
/// path already used by the other file-backed image features.
SteganographyImagePickerPolicy resolveSteganographyImagePickerPolicy({
  required bool isAndroid,
  required bool isWeb,
}) {
  if (isAndroid && !isWeb) {
    return const SteganographyImagePickerPolicy(
      type: FileType.custom,
      allowedExtensions: steganographyImagePickerExtensions,
    );
  }
  return const SteganographyImagePickerPolicy(
    type: FileType.image,
    allowedExtensions: null,
  );
}
