import 'toolbox_veracrypt_service/dependencies.dart';
import 'toolbox_veracrypt_service/support.dart';

void main() {
  test(
    'loads the complete FAT directory tree into a metadata-only index',
    () async {
      final service = ToolboxVeraCryptService();
      final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: createAutoDisposedNativeTestCredential('index tree'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: dataArea,
        pim: 1,
      );
      final opened = service.openSessionFromBytes(
        containerBytes: container,
        credential: createAutoDisposedNativeTestCredential('index tree'),
        pim: 1,
      );
      expect(opened.success, isTrue);
      final session = opened.session!;
      addTearDown(session.close);
      final volume = await session.openFat32Volume();

      final index = await ToolboxVeraCryptDirectoryIndex.build(volume: volume);

      expect(index.directoryCount, 2);
      expect(index.entryCount, 3);
      expect(index.find(const <String>['README.TXT'])?.isDirectory, isFalse);
      expect(
        index.find(const <String>['docs', 'note.txt'])?.size,
        greaterThan(0),
      );
      final docs = index.directoryByCluster(4)!;
      expect(index.clusterPathFor(docs), <int>[volume.rootCluster, 4]);
      expect(index.childrenOfCluster(4).single.displayName, 'NOTE.TXT');
    },
  );
}
