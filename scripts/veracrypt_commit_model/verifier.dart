// Abstract, secret-free P0.5 model for PLAN_027.
//
// This is not product VeraCrypt code and does not encode any container bytes.
// It exhaustively checks the approved commit/recovery state invariants before
// the clean-room implementation is allowed to enter P1.

import 'in_place_verifier.dart';
import 'replace_verifier.dart';
import 'source_admission_verifier.dart';
import 'verification_report.dart';

VerificationReport verifyCommitModel() {
  return VerificationReport(
    inPlace: verifyInPlaceModel(),
    sourceAdmissionCases: verifySourceAdmission(),
    replace: verifyReplaceModel(),
  );
}
