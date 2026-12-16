#!/usr/bin/env node

const fs = require('fs');
const path = require('path');

const root = path.resolve(__dirname, '..');
const appDelegatePath = path.join(root, 'ios', 'Runner', 'AppDelegate.swift');
const source = fs.readFileSync(appDelegatePath, 'utf8');
const failures = [];

function requireInvariant(condition, message) {
  if (!condition) {
    failures.push(message);
  }
}

function requireText(text, message) {
  requireInvariant(source.includes(text), message);
}

const launchStart = source.indexOf('override func application(');
const prepareStart = source.indexOf('private static func prepareProtectedStorage()');
const engineStart = source.indexOf('func didInitializeImplicitFlutterEngine(');
const launchSection = source.slice(launchStart, prepareStart);
const prepareSection = source.slice(prepareStart, engineStart);

requireInvariant(launchStart >= 0 && prepareStart > launchStart, 'launch/prepare methods missing');
requireInvariant(engineStart > prepareStart, 'prepare method boundary missing');
requireInvariant(
  launchSection.indexOf('Self.prepareProtectedStorage()') <
    launchSection.indexOf('super.application('),
  'protected roots must be prepared before Flutter launch',
);
requireInvariant(
  launchSection.indexOf('Self.protectedStorageMigrator.start(') >
    launchSection.indexOf('super.application('),
  'descendant migration must start only after successful Flutter launch',
);
requireInvariant(
  !prepareSection.includes('.enumerator('),
  'startup root preparation must not enumerate descendants',
);
requireInvariant(
  !prepareSection.includes('4096'),
  'startup root preparation must not contain an entry-count launch gate',
);

const directCipherVaultRoots =
  prepareSection.match(/appendingPathComponent\("cipher_vault"/g) || [];
requireInvariant(
  directCipherVaultRoots.length === 2,
  'exactly two cipher_vault roots must remain configured',
);
for (const leaf of [
  'cipher_vault_toolbox_exports',
  'cipher_vault_toolbox_stego_exports',
  'cipher_vault_toolbox_veracrypt_exports',
]) {
  const occurrences = prepareSection.split(`"${leaf}"`).length - 1;
  requireInvariant(occurrences === 1, `protected root ${leaf} must appear exactly once`);
}

requireText(
  'attributes: [.protectionKey: FileProtectionType.complete]',
  'root creation must request complete protection',
);
requireText(
  'backupValues.isExcludedFromBackup = true',
  'root backup exclusion must be applied',
);
requireText(
  'values.isExcludedFromBackup == true',
  'root backup exclusion must be read back',
);
requireText(
  'return try hasCompleteProtection(root, fileManager: fileManager)',
  'root complete protection must be read back',
);
requireText(
  'resolved.path == standardized.path',
  'root symlink resolution must fail closed',
);
requireText(
  'values.isDirectory == true && values.isSymbolicLink != true',
  'root type must be a non-symlink directory',
);

requireText('qos: .utility', 'descendant migration must run at utility QoS');
requireText(
  'private static let maxMutationsPerDirectoryPass = 64',
  'descendant mutation batches must remain bounded',
);
requireText(
  'private static let maxMutationsPerLaunch = 4096',
  'each launch must have a bounded background mutation budget',
);
requireText('queue.asyncAfter(', 'migration batches must yield between passes');
requireText(
  'case .alreadyProtected, .safelySkipped:',
  'already-protected and safely skipped entries must not consume mutation capacity',
);
requireText(
  'case .migrated:\n        successfulMutations += 1\n        remainingMutationBudget -= 1',
  'only successful protection changes may consume mutation capacity',
);
requireText(
  'if initialValues.isSymbolicLink == true',
  'child symlinks must be detected before mutation',
);
requireText(
  'guard wasDirectory || wasRegularFile else',
  'non-directory and non-regular child leaves must be safely rejected',
);
requireText(
  'isStrictDescendant(resolved, of: root)',
  'resolved child paths must remain under the exact root',
);
requireInvariant(
  !source.includes('.skipsPackageDescendants'),
  'existing package descendants must not be silently omitted from migration',
);

// Pure scheduling model for the Swift policy: every pass rescans from the
// beginning, already-protected or unsafe entries consume no mutation quota,
// and only a successful protection change consumes one slot.
function migratePass(entries, mutationLimit) {
  let successfulMutations = 0;
  let inspected = 0;
  for (const entry of entries) {
    inspected += 1;
    if (entry.kind !== 'regular' && entry.kind !== 'directory') {
      continue;
    }
    if (entry.protected) {
      continue;
    }
    entry.protected = true;
    successfulMutations += 1;
    if (successfulMutations >= mutationLimit) {
      return {inspected, successfulMutations, needsAnotherPass: true};
    }
  }
  return {inspected, successfulMutations, needsAnotherPass: false};
}

function migrateLaunch(entries, batchLimit, launchLimit) {
  let remaining = launchLimit;
  let passes = 0;
  while (remaining > 0) {
    const result = migratePass(entries, Math.min(batchLimit, remaining));
    remaining -= result.successfulMutations;
    passes += 1;
    if (!result.needsAnotherPass) {
      break;
    }
  }
  return {passes, migrated: launchLimit - remaining};
}

const entry4097 = Array.from({length: 4097}, (_, index) => ({
  kind: 'regular',
  protected: index < 4096,
}));
const result4097 = migratePass(entry4097, 64);
requireInvariant(entry4097[4096].protected, 'the 4097th valid child must be migrated');
requireInvariant(
  result4097.inspected === 4097 && result4097.successfulMutations === 1,
  'a protected 4096-entry prefix must not consume the migration quota',
);

const incremental = Array.from({length: 5000}, () => ({
  kind: 'regular',
  protected: false,
}));
let passes = 0;
while (incremental.some((entry) => !entry.protected) && passes < 100) {
  migratePass(incremental, 64);
  passes += 1;
}
requireInvariant(
  incremental.every((entry) => entry.protected),
  'repeated prefix rescans must eventually migrate every valid child',
);
requireInvariant(passes === Math.ceil(5000 / 64), 'incremental pass count is unexpected');

const launchBounded = Array.from({length: 5000}, () => ({
  kind: 'regular',
  protected: false,
}));
const firstLaunch = migrateLaunch(launchBounded, 64, 4096);
requireInvariant(
  firstLaunch.migrated === 4096 &&
    launchBounded.filter((entry) => entry.protected).length === 4096,
  'one launch must stop at its background mutation budget',
);
const secondLaunch = migrateLaunch(launchBounded, 64, 4096);
requireInvariant(
  secondLaunch.migrated === 904 && launchBounded.every((entry) => entry.protected),
  'a later launch must resume beyond the previously protected prefix',
);

const hostilePrefix = [
  {kind: 'symlink', protected: false},
  {kind: 'special', protected: false},
  {kind: 'regular', protected: false},
];
migratePass(hostilePrefix, 1);
requireInvariant(
  !hostilePrefix[0].protected && !hostilePrefix[1].protected,
  'unsafe leaves must never be treated as migrated',
);
requireInvariant(
  hostilePrefix[2].protected,
  'unsafe prefix leaves must not starve a later valid child',
);

if (failures.length > 0) {
  for (const failure of failures) {
    console.error(`iOS protected storage audit failed: ${failure}`);
  }
  process.exit(1);
}

console.log(
  `iOS protected storage audit passed: source invariants and ${passes} incremental passes verified.`,
);
