enum SourceTier { directCommit, replaceCommit, exportOnly, readOnly }

enum CommitMode { inPlace, durableReplace, exportNew, readOnly }

final class SourceProof {
  const SourceProof({
    required this.randomRead,
    required this.stableIdentity,
    required this.strongVersion,
    required this.frozenLength,
    required this.exclusiveLease,
    required this.crashIdentity,
    required this.readAfterWrite,
    required this.durableBarrier,
    required this.atomicCommitUnit,
    required this.journalAndParentDurable,
    required this.atomicReplace,
    required this.parentDurableSync,
    required this.ownedExportTarget,
    required this.stagedWritableTarget,
    required this.sameParentDomain,
    required this.stagedImageFullyVerified,
    required this.reopenedVersionBound,
  });

  factory SourceProof.fromMask(int mask) {
    bool bit(int index) => mask & (1 << index) != 0;

    return SourceProof(
      randomRead: bit(0),
      stableIdentity: bit(1),
      strongVersion: bit(2),
      frozenLength: bit(3),
      exclusiveLease: bit(4),
      crashIdentity: bit(5),
      readAfterWrite: bit(6),
      durableBarrier: bit(7),
      atomicCommitUnit: bit(8),
      journalAndParentDurable: bit(9),
      atomicReplace: bit(10),
      parentDurableSync: bit(11),
      ownedExportTarget: bit(12),
      stagedWritableTarget: bit(13),
      sameParentDomain: bit(14),
      stagedImageFullyVerified: bit(15),
      reopenedVersionBound: bit(16),
    );
  }

  final bool randomRead;
  final bool stableIdentity;
  final bool strongVersion;
  final bool frozenLength;
  final bool exclusiveLease;
  final bool crashIdentity;
  final bool readAfterWrite;
  final bool durableBarrier;
  final bool atomicCommitUnit;
  final bool journalAndParentDurable;
  final bool atomicReplace;
  final bool parentDurableSync;
  final bool ownedExportTarget;
  final bool stagedWritableTarget;
  final bool sameParentDomain;
  final bool stagedImageFullyVerified;
  final bool reopenedVersionBound;
}

bool admitSource(SourceTier tier, CommitMode mode, SourceProof proof) {
  return switch (mode) {
    CommitMode.inPlace =>
      tier == SourceTier.directCommit && _hasDirectCommitProof(proof),
    CommitMode.durableReplace =>
      (tier == SourceTier.directCommit || tier == SourceTier.replaceCommit) &&
          _hasReplaceProof(proof),
    CommitMode.exportNew =>
      tier != SourceTier.readOnly &&
          proof.randomRead &&
          proof.ownedExportTarget,
    CommitMode.readOnly => proof.randomRead,
  };
}

bool _hasDirectCommitProof(SourceProof proof) =>
    proof.randomRead &&
    proof.stableIdentity &&
    proof.strongVersion &&
    proof.frozenLength &&
    proof.exclusiveLease &&
    proof.crashIdentity &&
    proof.readAfterWrite &&
    proof.durableBarrier &&
    proof.atomicCommitUnit &&
    proof.journalAndParentDurable;

bool _hasReplaceProof(SourceProof proof) =>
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
    proof.reopenedVersionBound;
