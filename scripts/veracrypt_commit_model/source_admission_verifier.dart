import 'assertions.dart';
import 'source_admission_model.dart';

int verifySourceAdmission() {
  var cases = 0;
  for (var mask = 0; mask < 1 << 17; mask++) {
    final proof = SourceProof.fromMask(mask);
    for (final tier in SourceTier.values) {
      for (final mode in CommitMode.values) {
        cases++;
        final actual = admitSource(tier, mode, proof);
        final expected = _expectedAdmission(tier, mode, proof);
        requireInvariant(
          actual == expected,
          'Source admission accepted a capability downgrade.',
        );
      }
    }
  }
  requireInvariant(cases == 2097152, 'Source admission matrix size changed.');
  return cases;
}

bool _expectedAdmission(SourceTier tier, CommitMode mode, SourceProof proof) {
  return switch (mode) {
    CommitMode.inPlace =>
      tier == SourceTier.directCommit &&
          proof.randomRead &&
          proof.stableIdentity &&
          proof.strongVersion &&
          proof.frozenLength &&
          proof.exclusiveLease &&
          proof.crashIdentity &&
          proof.readAfterWrite &&
          proof.durableBarrier &&
          proof.atomicCommitUnit &&
          proof.journalAndParentDurable,
    CommitMode.durableReplace =>
      tier.index <= SourceTier.replaceCommit.index &&
          proof.randomRead &&
          proof.stableIdentity &&
          proof.strongVersion &&
          proof.frozenLength &&
          proof.durableBarrier &&
          proof.atomicReplace &&
          proof.parentDurableSync &&
          proof.stagedWritableTarget &&
          proof.sameParentDomain &&
          proof.stagedImageFullyVerified &&
          proof.reopenedVersionBound,
    CommitMode.exportNew =>
      tier != SourceTier.readOnly &&
          proof.randomRead &&
          proof.ownedExportTarget,
    CommitMode.readOnly => proof.randomRead,
  };
}
