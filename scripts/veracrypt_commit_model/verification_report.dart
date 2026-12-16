final class InPlaceVerificationReport {
  const InPlaceVerificationReport({
    required this.transitionPairs,
    required this.acceptedTransitions,
    required this.recoveryCases,
    required this.evidenceCases,
  });

  final int transitionPairs;
  final int acceptedTransitions;
  final int recoveryCases;
  final int evidenceCases;
}

final class ReplaceVerificationReport {
  const ReplaceVerificationReport({
    required this.transitionPairs,
    required this.acceptedTransitions,
    required this.recoveryCases,
    required this.evidenceCases,
  });

  final int transitionPairs;
  final int acceptedTransitions;
  final int recoveryCases;
  final int evidenceCases;
}

final class VerificationReport {
  const VerificationReport({
    required this.inPlace,
    required this.sourceAdmissionCases,
    required this.replace,
  });

  final InPlaceVerificationReport inPlace;
  final int sourceAdmissionCases;
  final ReplaceVerificationReport replace;

  int get totalCases =>
      inPlace.transitionPairs +
      inPlace.recoveryCases +
      sourceAdmissionCases +
      inPlace.evidenceCases +
      replace.transitionPairs +
      replace.recoveryCases +
      replace.evidenceCases;

  String describe() =>
      'VeraCrypt commit model verified: '
      '${inPlace.transitionPairs} state/event pairs '
      '(${inPlace.acceptedTransitions} accepted transitions), '
      '${inPlace.recoveryCases} recovery observations, '
      '$sourceAdmissionCases source admissions, '
      '${inPlace.evidenceCases} durability/discard evidence cases; '
      '${replace.transitionPairs} replace state/event pairs '
      '(${replace.acceptedTransitions} accepted), '
      '${replace.recoveryCases} replace recovery observations and '
      '${replace.evidenceCases} replace evidence cases; '
      '$totalCases total cases.';
}
