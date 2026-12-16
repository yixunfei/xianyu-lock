import '../domain/text_steganography_models.dart';

abstract interface class TextSteganographyPublicOutputWriter {
  Future<String?> save(
    List<String> carriers, {
    TextSteganographyCarrierPoolBudget poolBudget =
        TextSteganographyCarrierPoolBudget.defaultBudget,
  });
}
