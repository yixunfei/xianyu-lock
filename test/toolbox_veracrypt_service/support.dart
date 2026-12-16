import 'dependencies.dart';

CryptoNativeCredentialHandle veraCryptTestCredential(String value) =>
    createAutoDisposedNativeTestCredential(value);

Uint8List veraCryptTestSyntheticFat32DataArea() {
  final bytes = Uint8List(4096);
  bytes[0] = 0xeb;
  bytes[1] = 0x58;
  bytes[2] = 0x90;
  const oem = <int>[77, 83, 68, 79, 83, 53, 46, 48];
  bytes.setRange(3, 11, oem);
  bytes[11] = 0x00;
  bytes[12] = 0x02;
  bytes[13] = 0x08;
  bytes[14] = 0x20;
  bytes[16] = 0x02;
  const fat32 = <int>[70, 65, 84, 51, 50, 32, 32, 32];
  bytes.setRange(82, 90, fat32);
  for (var index = 90; index < bytes.length - 2; index += 1) {
    bytes[index] = (index * 29 + 7) & 0xff;
  }
  bytes[510] = 0x55;
  bytes[511] = 0xaa;
  return bytes;
}

String veraCryptTestHex(List<int> bytes) {
  final buffer = StringBuffer();
  for (final byte in bytes) {
    buffer.write(byte.toRadixString(16).padLeft(2, '0'));
  }
  return buffer.toString();
}

Uint8List veraCryptTestHexToBytes(String hex) {
  final bytes = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < bytes.length; i += 1) {
    bytes[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return bytes;
}

Uint8List veraCryptTestReverseBytes(Uint8List bytes) {
  return Uint8List.fromList(bytes.reversed.toList());
}

int veraCryptTestIndexOfBytes(List<int> haystack, List<int> needle) {
  if (needle.isEmpty || haystack.length < needle.length) {
    return -1;
  }
  for (var start = 0; start <= haystack.length - needle.length; start += 1) {
    var matches = true;
    for (var offset = 0; offset < needle.length; offset += 1) {
      if (haystack[start + offset] != needle[offset]) {
        matches = false;
        break;
      }
    }
    if (matches) {
      return start;
    }
  }
  return -1;
}

bool veraCryptTestAnyNonZeroRange(Uint8List bytes, int start, int end) {
  for (var index = start; index < end; index += 1) {
    if (bytes[index] != 0) {
      return true;
    }
  }
  return false;
}

// === FAT32 synthetic data-area builders (PLAN_349) ===
//
// Builds a small but real FAT32 image as the encrypted data-area plaintext,
// so the VeraCrypt session + FAT32 volume parser can be exercised end-to-end
// without a real .hc container.
//
// Layout (bytesPerSector=512, sectorsPerCluster=1):
//   sector 0      : FAT32 boot sector (BPB)
//   sectors 1..31 : reserved (zeroed)
//   sector 32     : FAT #0 (1 sector, 128 entries)
//   sector 33     : FAT #1 (mirror, 1 sector)
//   sector 34     : cluster 2 -> root directory (README.TXT, docs/)
//   sector 35     : cluster 3 -> README.TXT file payload
//   sector 36     : cluster 4 -> docs/ directory (NOTE.TXT, plus "."/"..")
//   sector 37     : cluster 5 -> NOTE.TXT file payload
// Total: 64 sectors = 32768 bytes.

const int veraCryptTestFat32BytesPerSector = 512;
const int veraCryptTestFat32SectorsPerCluster = 1;
const int veraCryptTestFat32ReservedSectors = 32;
const int veraCryptTestFat32NumFats = 2;
const int veraCryptTestFat32SectorsPerFat = 1;
const int veraCryptTestFat32RootCluster = 2;
const int veraCryptTestFat32TotalSectors = 64;
const int veraCryptTestFat32ClusterRegionStart =
    (veraCryptTestFat32ReservedSectors +
        veraCryptTestFat32NumFats * veraCryptTestFat32SectorsPerFat) *
    veraCryptTestFat32BytesPerSector;
const int veraCryptTestFat32BytesPerCluster =
    veraCryptTestFat32BytesPerSector * veraCryptTestFat32SectorsPerCluster;

const int veraCryptTestFat12BytesPerSector = 512;
const int veraCryptTestFat12SectorsPerCluster = 1;
const int veraCryptTestFat12ReservedSectors = 1;
const int veraCryptTestFat12NumFats = 2;
const int veraCryptTestFat12RootEntryCount = 512;
const int veraCryptTestFat12SectorsPerFat = 5;
const int veraCryptTestFat12TotalSectors = 1536;
const int veraCryptTestFat12RootDirectorySectors =
    ((veraCryptTestFat12RootEntryCount * 32) +
        veraCryptTestFat12BytesPerSector -
        1) ~/
    veraCryptTestFat12BytesPerSector;
const int veraCryptTestFat12RootDirectoryStart =
    (veraCryptTestFat12ReservedSectors +
        veraCryptTestFat12NumFats * veraCryptTestFat12SectorsPerFat) *
    veraCryptTestFat12BytesPerSector;
const int veraCryptTestFat12ClusterRegionStart =
    (veraCryptTestFat12ReservedSectors +
        veraCryptTestFat12NumFats * veraCryptTestFat12SectorsPerFat +
        veraCryptTestFat12RootDirectorySectors) *
    veraCryptTestFat12BytesPerSector;
const int veraCryptTestFat12BytesPerCluster =
    veraCryptTestFat12BytesPerSector * veraCryptTestFat12SectorsPerCluster;

const int veraCryptTestFat16BytesPerSector = 512;
const int veraCryptTestFat16ReservedSectors = 1;
const int veraCryptTestFat16NumFats = 2;
const int veraCryptTestFat16RootEntryCount = 512;
const int veraCryptTestFat16SectorsPerFat = 20;
const int veraCryptTestFat16TotalSectors = 5000;
const int veraCryptTestFat16RootDirectorySectors = 32;
const int veraCryptTestFat16RootDirectoryStart =
    (veraCryptTestFat16ReservedSectors +
        veraCryptTestFat16NumFats * veraCryptTestFat16SectorsPerFat) *
    veraCryptTestFat16BytesPerSector;
const int veraCryptTestFat16ClusterRegionStart =
    (veraCryptTestFat16ReservedSectors +
        veraCryptTestFat16NumFats * veraCryptTestFat16SectorsPerFat +
        veraCryptTestFat16RootDirectorySectors) *
    veraCryptTestFat16BytesPerSector;

Uint8List veraCryptTestSyntheticFat32FilePayload() {
  // A short, recognizable, deterministic payload.
  final text = 'VeraCrypt FAT32 probe payload';
  return Uint8List.fromList(utf8.encode(text));
}

Uint8List veraCryptTestSyntheticFat12FilePayload() {
  return Uint8List.fromList(utf8.encode('FAT12 hello!'));
}

Uint8List veraCryptTestSyntheticFat32NotePayload() {
  return Uint8List.fromList(utf8.encode('nested note'));
}

Uint8List veraCryptTestSyntheticFat12DataAreaWithFiles() {
  final bytes = Uint8List(
    veraCryptTestFat12TotalSectors * veraCryptTestFat12BytesPerSector,
  );
  veraCryptTestWriteFat12BootSector(bytes);
  for (var fat = 0; fat < veraCryptTestFat12NumFats; fat += 1) {
    final fatOffset =
        (veraCryptTestFat12ReservedSectors +
            fat * veraCryptTestFat12SectorsPerFat) *
        veraCryptTestFat12BytesPerSector;
    bytes[fatOffset] = 0xf8;
    bytes[fatOffset + 1] = 0xff;
    bytes[fatOffset + 2] = 0xff;
    veraCryptTestSetFat12Entry(
      bytes,
      fatOffset: fatOffset,
      cluster: 2,
      value: 0x0fff,
    );
  }
  final payload = veraCryptTestSyntheticFat12FilePayload();
  veraCryptTestWriteShortDirEntry(
    bytes,
    veraCryptTestFat12RootDirectoryStart,
    'ROOT',
    'TXT',
    0x20,
    2,
    payload.length,
  );
  bytes.setRange(
    veraCryptTestFat12ClusterToOffset(2),
    veraCryptTestFat12ClusterToOffset(2) + payload.length,
    payload,
  );
  return bytes;
}

Uint8List veraCryptTestSyntheticFat16DataAreaWithFiles() {
  final bytes = Uint8List(
    veraCryptTestFat16TotalSectors * veraCryptTestFat16BytesPerSector,
  );
  _veraCryptTestWriteFat16BootSector(bytes);
  for (var fat = 0; fat < veraCryptTestFat16NumFats; fat += 1) {
    final fatOffset =
        (veraCryptTestFat16ReservedSectors +
            fat * veraCryptTestFat16SectorsPerFat) *
        veraCryptTestFat16BytesPerSector;
    _veraCryptTestSetFat16Entry(bytes, fatOffset, 0, 0xfff8);
    _veraCryptTestSetFat16Entry(bytes, fatOffset, 1, 0xffff);
    _veraCryptTestSetFat16Entry(bytes, fatOffset, 2, 0xffff);
  }
  final payload = Uint8List.fromList(utf8.encode('FAT16 hello!'));
  veraCryptTestWriteShortDirEntry(
    bytes,
    veraCryptTestFat16RootDirectoryStart,
    'ROOT16',
    'TXT',
    0x20,
    2,
    payload.length,
  );
  bytes.setRange(
    veraCryptTestFat16ClusterRegionStart,
    veraCryptTestFat16ClusterRegionStart + payload.length,
    payload,
  );
  return bytes;
}

void _veraCryptTestWriteFat16BootSector(Uint8List bytes) {
  bytes[0] = 0xeb;
  bytes[1] = 0x3c;
  bytes[2] = 0x90;
  const oem = 'MSDOS5.0';
  for (var index = 0; index < oem.length; index += 1) {
    bytes[3 + index] = oem.codeUnitAt(index);
  }
  bytes[11] = 0x00;
  bytes[12] = 0x02;
  bytes[13] = 1;
  bytes[14] = veraCryptTestFat16ReservedSectors;
  bytes[16] = veraCryptTestFat16NumFats;
  bytes[17] = veraCryptTestFat16RootEntryCount & 0xff;
  bytes[18] = veraCryptTestFat16RootEntryCount >> 8;
  bytes[19] = veraCryptTestFat16TotalSectors & 0xff;
  bytes[20] = veraCryptTestFat16TotalSectors >> 8;
  bytes[21] = 0xf8;
  bytes[22] = veraCryptTestFat16SectorsPerFat;
  bytes[24] = 1;
  bytes[26] = 1;
  bytes[38] = 0x29;
  const label = 'NO NAME    ';
  for (var index = 0; index < label.length; index += 1) {
    bytes[43 + index] = label.codeUnitAt(index);
  }
  const fat16Label = 'FAT16   ';
  for (var index = 0; index < fat16Label.length; index += 1) {
    bytes[54 + index] = fat16Label.codeUnitAt(index);
  }
  bytes[510] = 0x55;
  bytes[511] = 0xaa;
}

void _veraCryptTestSetFat16Entry(
  Uint8List bytes,
  int fatOffset,
  int cluster,
  int value,
) {
  final offset = fatOffset + cluster * 2;
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
}

void veraCryptTestWriteFat32BootSector(Uint8List bytes) {
  bytes[0] = 0xeb;
  bytes[1] = 0x58;
  bytes[2] = 0x90;
  const oem = 'MSWIN4.1';
  for (var i = 0; i < oem.length; i++) {
    bytes[3 + i] = oem.codeUnitAt(i);
  }
  // bytesPerSector (LE u16 @ 11)
  bytes[11] = veraCryptTestFat32BytesPerSector & 0xff;
  bytes[12] = (veraCryptTestFat32BytesPerSector >> 8) & 0xff;
  // sectorsPerCluster (@ 13)
  bytes[13] = veraCryptTestFat32SectorsPerCluster;
  // reservedSectors (LE u16 @ 14)
  bytes[14] = veraCryptTestFat32ReservedSectors & 0xff;
  bytes[15] = (veraCryptTestFat32ReservedSectors >> 8) & 0xff;
  // numFats (@ 16)
  bytes[16] = veraCryptTestFat32NumFats;
  // rootEntries16 (@ 17..19) = 0 for FAT32
  bytes[17] = 0;
  bytes[18] = 0;
  // totalSectors16 (@ 19..21) = 0 -> use 32-bit field
  bytes[19] = 0;
  bytes[20] = 0;
  // media descriptor (@ 21)
  bytes[21] = 0xf8;
  // sectorsPerFat16 (@ 22..24) = 0 for FAT32
  bytes[22] = 0;
  bytes[23] = 0;
  // sectorsPerTrack (@ 24..26)
  bytes[24] = 1;
  bytes[25] = 0;
  // numHeads (@ 26..28)
  bytes[26] = 1;
  bytes[27] = 0;
  // hiddenSectors (@ 28..32) = 0
  // totalSectors32 (@ 32..36)
  bytes[32] = veraCryptTestFat32TotalSectors & 0xff;
  bytes[33] = (veraCryptTestFat32TotalSectors >> 8) & 0xff;
  bytes[34] = (veraCryptTestFat32TotalSectors >> 16) & 0xff;
  bytes[35] = (veraCryptTestFat32TotalSectors >> 24) & 0xff;
  // sectorsPerFat32 (@ 36..40)
  bytes[36] = veraCryptTestFat32SectorsPerFat & 0xff;
  bytes[37] = (veraCryptTestFat32SectorsPerFat >> 8) & 0xff;
  bytes[38] = (veraCryptTestFat32SectorsPerFat >> 16) & 0xff;
  bytes[39] = (veraCryptTestFat32SectorsPerFat >> 24) & 0xff;
  // flags (@ 40..44) = 0
  // rootCluster (@ 44..48)
  bytes[44] = veraCryptTestFat32RootCluster & 0xff;
  bytes[45] = (veraCryptTestFat32RootCluster >> 8) & 0xff;
  bytes[46] = (veraCryptTestFat32RootCluster >> 16) & 0xff;
  bytes[47] = (veraCryptTestFat32RootCluster >> 24) & 0xff;
  // fsinfo (@ 48..52) = 1
  bytes[48] = 1;
  // backupBootSector (@ 52..56) = 6
  bytes[52] = 6;
  // FS-type label "FAT32   " @ 82..90
  const fat32Label = [70, 65, 84, 51, 50, 32, 32, 32]; // "FAT32   "
  for (var i = 0; i < fat32Label.length; i++) {
    bytes[82 + i] = fat32Label[i];
  }
  // boot signature
  bytes[510] = 0x55;
  bytes[511] = 0xaa;
}

void veraCryptTestWriteFat12BootSector(Uint8List bytes) {
  bytes[0] = 0xeb;
  bytes[1] = 0x3c;
  bytes[2] = 0x90;
  const oem = 'MSDOS5.0';
  for (var i = 0; i < oem.length; i++) {
    bytes[3 + i] = oem.codeUnitAt(i);
  }
  bytes[11] = veraCryptTestFat12BytesPerSector & 0xff;
  bytes[12] = (veraCryptTestFat12BytesPerSector >> 8) & 0xff;
  bytes[13] = veraCryptTestFat12SectorsPerCluster;
  bytes[14] = veraCryptTestFat12ReservedSectors & 0xff;
  bytes[15] = (veraCryptTestFat12ReservedSectors >> 8) & 0xff;
  bytes[16] = veraCryptTestFat12NumFats;
  bytes[17] = veraCryptTestFat12RootEntryCount & 0xff;
  bytes[18] = (veraCryptTestFat12RootEntryCount >> 8) & 0xff;
  bytes[19] = veraCryptTestFat12TotalSectors & 0xff;
  bytes[20] = (veraCryptTestFat12TotalSectors >> 8) & 0xff;
  bytes[21] = 0xf8;
  bytes[22] = veraCryptTestFat12SectorsPerFat & 0xff;
  bytes[23] = (veraCryptTestFat12SectorsPerFat >> 8) & 0xff;
  bytes[24] = 1;
  bytes[26] = 1;
  bytes[38] = 0x29;
  const label = 'NO NAME    ';
  for (var i = 0; i < label.length; i++) {
    bytes[43 + i] = label.codeUnitAt(i);
  }
  const fat12Label = 'FAT12   ';
  for (var i = 0; i < fat12Label.length; i++) {
    bytes[54 + i] = fat12Label.codeUnitAt(i);
  }
  bytes[510] = 0x55;
  bytes[511] = 0xaa;
}

void veraCryptTestSetFat32Entry(Uint8List bytes, int cluster, int value) {
  final offset =
      veraCryptTestFat32ReservedSectors * veraCryptTestFat32BytesPerSector +
      cluster * 4;
  bytes[offset] = value & 0xff;
  bytes[offset + 1] = (value >> 8) & 0xff;
  bytes[offset + 2] = (value >> 16) & 0xff;
  bytes[offset + 3] = (value >> 24) & 0xff;
}

void veraCryptTestSetFat12Entry(
  Uint8List bytes, {
  required int fatOffset,
  required int cluster,
  required int value,
}) {
  final offset = fatOffset + cluster + (cluster ~/ 2);
  final current = bytes[offset] | (bytes[offset + 1] << 8);
  final packed = cluster.isEven
      ? (current & 0xf000) | (value & 0x0fff)
      : (current & 0x000f) | ((value & 0x0fff) << 4);
  bytes[offset] = packed & 0xff;
  bytes[offset + 1] = (packed >> 8) & 0xff;
}

int veraCryptTestClusterToOffset(int cluster) {
  return veraCryptTestFat32ClusterRegionStart +
      (cluster - 2) * veraCryptTestFat32BytesPerCluster;
}

Uint8List veraCryptTestFillSyntheticFat32Clusters(
  Uint8List dataArea,
  List<int> clusters,
) {
  final output = Uint8List(clusters.length * veraCryptTestFat32BytesPerCluster);
  for (var chainIndex = 0; chainIndex < clusters.length; chainIndex += 1) {
    final cluster = clusters[chainIndex];
    final clusterOffset = veraCryptTestClusterToOffset(cluster);
    for (
      var byteIndex = 0;
      byteIndex < veraCryptTestFat32BytesPerCluster;
      byteIndex += 1
    ) {
      final value = (cluster * 29 + byteIndex * 7) & 0xff;
      dataArea[clusterOffset + byteIndex] = value;
      output[chainIndex * veraCryptTestFat32BytesPerCluster + byteIndex] =
          value;
    }
  }
  return output;
}

Uint8List veraCryptTestSyntheticFat32ScatteredChainDataArea() {
  const bytesPerSector = 512;
  const sectorsPerCluster = 1;
  const reservedSectors = 1;
  const numFats = 1;
  const sectorsPerFat = 4;
  const rootCluster = 2;
  const clusterCount = 390;
  const totalSectors =
      reservedSectors +
      numFats * sectorsPerFat +
      clusterCount * sectorsPerCluster;
  final bytes = Uint8List(totalSectors * bytesPerSector);

  void writeLe16(int offset, int value) {
    bytes[offset] = value & 0xff;
    bytes[offset + 1] = (value >> 8) & 0xff;
  }

  void writeLe32(int offset, int value) {
    bytes[offset] = value & 0xff;
    bytes[offset + 1] = (value >> 8) & 0xff;
    bytes[offset + 2] = (value >> 16) & 0xff;
    bytes[offset + 3] = (value >> 24) & 0xff;
  }

  void setFatEntry(int cluster, int value) {
    writeLe32(reservedSectors * bytesPerSector + cluster * 4, value);
  }

  int clusterOffset(int cluster) {
    final clusterRegionStart =
        (reservedSectors + numFats * sectorsPerFat) * bytesPerSector;
    return clusterRegionStart + (cluster - 2) * bytesPerSector;
  }

  bytes[0] = 0xeb;
  bytes[1] = 0x58;
  bytes[2] = 0x90;
  writeLe16(11, bytesPerSector);
  bytes[13] = sectorsPerCluster;
  writeLe16(14, reservedSectors);
  bytes[16] = numFats;
  writeLe32(32, totalSectors);
  writeLe32(36, sectorsPerFat);
  writeLe32(44, rootCluster);
  const label = 'FAT32   ';
  for (var i = 0; i < label.length; i += 1) {
    bytes[82 + i] = label.codeUnitAt(i);
  }
  bytes[510] = 0x55;
  bytes[511] = 0xaa;

  setFatEntry(0, 0x0ffffff8);
  setFatEntry(1, 0x0fffffff);
  setFatEntry(rootCluster, 0x0fffffff);
  setFatEntry(3, 130);
  setFatEntry(130, 258);
  setFatEntry(258, 0x0fffffff);
  bytes[clusterOffset(rootCluster)] = 0;
  for (final cluster in const <int>[3, 130, 258]) {
    final offset = clusterOffset(cluster);
    for (var index = 0; index < bytesPerSector; index += 1) {
      bytes[offset + index] = (cluster * 29 + index * 7) & 0xff;
    }
  }
  return bytes;
}

int veraCryptTestFat12ClusterToOffset(int cluster) {
  return veraCryptTestFat12ClusterRegionStart +
      (cluster - 2) * veraCryptTestFat12BytesPerCluster;
}

void veraCryptTestWriteShortDirEntry(
  Uint8List bytes,
  int offset,
  String name83,
  String ext,
  int attr,
  int firstCluster,
  int size, {
  int ntCase = 0,
}) {
  // Short name field is 11 bytes: 8 name + 3 ext, space-padded.
  final nameField = List<int>.filled(11, 0x20);
  final nameBytes = name83.codeUnits;
  for (var i = 0; i < nameBytes.length && i < 8; i++) {
    nameField[i] = nameBytes[i];
  }
  final extBytes = ext.codeUnits;
  for (var i = 0; i < extBytes.length && i < 3; i++) {
    nameField[8 + i] = extBytes[i];
  }
  for (var i = 0; i < 11; i++) {
    bytes[offset + i] = nameField[i];
  }
  bytes[offset + 11] = attr;
  // Offset +12 is the NT/reserved case-info byte: 0x08 base lowercased,
  // 0x10 extension lowercased. Used by the NT-lowercase test.
  bytes[offset + 12] = ntCase & 0xff;
  // createTime/date/access fields left zero
  bytes[offset + 20] = (firstCluster >> 16) & 0xff;
  bytes[offset + 21] = (firstCluster >> 24) & 0xff;
  bytes[offset + 26] = firstCluster & 0xff;
  bytes[offset + 27] = (firstCluster >> 8) & 0xff;
  bytes[offset + 28] = size & 0xff;
  bytes[offset + 29] = (size >> 8) & 0xff;
  bytes[offset + 30] = (size >> 16) & 0xff;
  bytes[offset + 31] = (size >> 24) & 0xff;
}

void veraCryptTestWriteDotDotEntry(
  Uint8List bytes,
  int offset,
  int cluster,
  bool isDot,
) {
  final label = isDot ? '.' : '..';
  final nameField = List<int>.filled(11, 0x20);
  nameField[0] = label.codeUnitAt(0);
  if (!isDot) {
    nameField[1] = label.codeUnitAt(1);
  }
  for (var i = 0; i < 11; i++) {
    bytes[offset + i] = nameField[i];
  }
  bytes[offset + 11] = 0x10; // directory attribute
  if (cluster > 0) {
    bytes[offset + 20] = (cluster >> 16) & 0xff;
    bytes[offset + 21] = (cluster >> 24) & 0xff;
    bytes[offset + 26] = cluster & 0xff;
    bytes[offset + 27] = (cluster >> 8) & 0xff;
  }
}

Uint8List veraCryptTestSyntheticFat32OversizedDirectoryDataArea() {
  const bytesPerSector = 4096;
  const sectorsPerCluster = 128;
  const reservedSectors = 1;
  const numFats = 1;
  const sectorsPerFat = 1;
  const rootCluster = 2;
  const clusterCount = 3;
  const totalSectors =
      reservedSectors +
      numFats * sectorsPerFat +
      clusterCount * sectorsPerCluster;
  final bytes = Uint8List(totalSectors * bytesPerSector);

  void writeLe16(int offset, int value) {
    bytes[offset] = value & 0xff;
    bytes[offset + 1] = (value >> 8) & 0xff;
  }

  void writeLe32(int offset, int value) {
    bytes[offset] = value & 0xff;
    bytes[offset + 1] = (value >> 8) & 0xff;
    bytes[offset + 2] = (value >> 16) & 0xff;
    bytes[offset + 3] = (value >> 24) & 0xff;
  }

  void setFat32Entry(int cluster, int value) {
    final offset = reservedSectors * bytesPerSector + cluster * 4;
    writeLe32(offset, value);
  }

  bytes[0] = 0xeb;
  bytes[1] = 0x58;
  bytes[2] = 0x90;
  const oem = 'MSWIN4.1';
  for (var i = 0; i < oem.length; i += 1) {
    bytes[3 + i] = oem.codeUnitAt(i);
  }
  writeLe16(11, bytesPerSector);
  bytes[13] = sectorsPerCluster;
  writeLe16(14, reservedSectors);
  bytes[16] = numFats;
  writeLe32(32, totalSectors);
  writeLe32(36, sectorsPerFat);
  writeLe32(44, rootCluster);
  const fat32Label = 'FAT32   ';
  for (var i = 0; i < fat32Label.length; i += 1) {
    bytes[82 + i] = fat32Label.codeUnitAt(i);
  }
  bytes[510] = 0x55;
  bytes[511] = 0xaa;

  setFat32Entry(0, 0x0ffffff8);
  setFat32Entry(1, 0x0fffffff);
  setFat32Entry(2, 3);
  setFat32Entry(3, 0x0fffffff);
  return bytes;
}

int veraCryptTestLfnChecksum(String shortName83) {
  // shortName83 must be the 11-byte 8.3 field (name+ext, space padded).
  var sum = 0;
  final padded = List<int>.filled(11, 0x20);
  final up = shortName83.toUpperCase();
  for (var i = 0; i < up.length && i < 11; i++) {
    padded[i] = up.codeUnitAt(i);
  }
  for (var i = 0; i < 11; i++) {
    sum = ((sum & 1) << 7) + (sum >> 1) + padded[i];
    sum = sum & 0xff;
  }
  return sum;
}

/// Writes LFN directory entries for [longName] immediately before the short
/// entry. Returns the number of 32-byte slots consumed.
int veraCryptTestWriteLfnEntries(
  Uint8List bytes,
  int offset,
  String longName,
  int checksum,
) {
  final units = longName.codeUnits;
  // Pad with a terminating NUL then 0xffff fillers, FAT32 convention.
  final padded = <int>[...units, 0x0000];
  while (padded.length % 13 != 0) {
    padded.add(0xffff);
  }
  final chunkCount = padded.length ~/ 13;
  // Physical order: highest sequence first. Sequence values are 1-based.
  for (var chunk = chunkCount - 1; chunk >= 0; chunk--) {
    final physicalIndex = chunkCount - 1 - chunk;
    final entryOffset = offset + physicalIndex * 32;
    var seq = chunk + 1;
    if (chunk == chunkCount - 1) {
      seq |= 0x40; // last logical chunk = first physical chunk flag
    }
    bytes[entryOffset] = seq & 0xff;
    bytes[entryOffset + 11] = 0x0f; // LFN attribute
    bytes[entryOffset + 12] = 0; // type
    bytes[entryOffset + 13] = checksum & 0xff;
    // Name chars for this chunk: positions 0-4 at [1..11), 5-10 at [14..26),
    // 11-12 at [28..32).
    for (var i = 0; i < 5; i++) {
      final unit = padded[chunk * 13 + i];
      bytes[entryOffset + 1 + i * 2] = unit & 0xff;
      bytes[entryOffset + 2 + i * 2] = (unit >> 8) & 0xff;
    }
    for (var i = 0; i < 6; i++) {
      final unit = padded[chunk * 13 + 5 + i];
      bytes[entryOffset + 14 + i * 2] = unit & 0xff;
      bytes[entryOffset + 15 + i * 2] = (unit >> 8) & 0xff;
    }
    for (var i = 0; i < 2; i++) {
      final unit = padded[chunk * 13 + 11 + i];
      bytes[entryOffset + 28 + i * 2] = unit & 0xff;
      bytes[entryOffset + 29 + i * 2] = (unit >> 8) & 0xff;
    }
  }
  return chunkCount;
}

Uint8List veraCryptTestSyntheticFat32DataAreaWithFiles({
  bool cyclicChain = false,
  bool longNames = false,
  bool zeroLengthFile = false,
  bool badCluster = false,
}) {
  final bytes = Uint8List(
    veraCryptTestFat32TotalSectors * veraCryptTestFat32BytesPerSector,
  );
  veraCryptTestWriteFat32BootSector(bytes);
  _configureSyntheticFat32AllocationTable(
    bytes,
    cyclicChain: cyclicChain,
    badCluster: badCluster,
  );
  final readMe = veraCryptTestSyntheticFat32FilePayload();
  final note = veraCryptTestSyntheticFat32NotePayload();
  _writeSyntheticFat32RootDirectory(
    bytes,
    readMe: readMe,
    longNames: longNames,
    zeroLengthFile: zeroLengthFile,
  );
  _writeSyntheticFat32Payloads(bytes, readMe: readMe, note: note);
  return bytes;
}

void _configureSyntheticFat32AllocationTable(
  Uint8List bytes, {
  required bool cyclicChain,
  required bool badCluster,
}) {
  veraCryptTestSetFat32Entry(bytes, 0, 0x0ffffff8);
  veraCryptTestSetFat32Entry(bytes, 1, 0x0fffffff);
  veraCryptTestSetFat32Entry(bytes, 2, 0x0fffffff);
  if (cyclicChain) {
    veraCryptTestSetFat32Entry(bytes, 3, 3);
  } else if (badCluster) {
    veraCryptTestSetFat32Entry(bytes, 3, 0x0ffffff7);
  } else {
    veraCryptTestSetFat32Entry(bytes, 3, 0x0fffffff);
  }
  veraCryptTestSetFat32Entry(bytes, 4, 0x0fffffff);
  veraCryptTestSetFat32Entry(bytes, 5, 0x0fffffff);
  for (var cluster = 0; cluster <= 5; cluster++) {
    final value =
        bytes[veraCryptTestFat32ReservedSectors *
                veraCryptTestFat32BytesPerSector +
            cluster * 4] |
        (bytes[veraCryptTestFat32ReservedSectors *
                    veraCryptTestFat32BytesPerSector +
                cluster * 4 +
                1] <<
            8) |
        (bytes[veraCryptTestFat32ReservedSectors *
                    veraCryptTestFat32BytesPerSector +
                cluster * 4 +
                2] <<
            16) |
        (bytes[veraCryptTestFat32ReservedSectors *
                    veraCryptTestFat32BytesPerSector +
                cluster * 4 +
                3] <<
            24);
    final mirrorOffset =
        (veraCryptTestFat32ReservedSectors + 1) *
            veraCryptTestFat32BytesPerSector +
        cluster * 4;
    bytes[mirrorOffset] = value & 0xff;
    bytes[mirrorOffset + 1] = (value >> 8) & 0xff;
    bytes[mirrorOffset + 2] = (value >> 16) & 0xff;
    bytes[mirrorOffset + 3] = (value >> 24) & 0xff;
  }
}

void _writeSyntheticFat32RootDirectory(
  Uint8List bytes, {
  required Uint8List readMe,
  required bool longNames,
  required bool zeroLengthFile,
}) {
  final rootOffset = veraCryptTestClusterToOffset(2);
  var cursor = rootOffset;
  if (longNames) {
    final lfnSlots = veraCryptTestWriteLfnEntries(
      bytes,
      cursor,
      'read me notes.txt',
      // 8.3 field = name padded to 8 + ext: 'README  ' + 'TXT' (2 spaces).
      veraCryptTestLfnChecksum('README  TXT'),
    );
    cursor += lfnSlots * 32;
  }
  veraCryptTestWriteShortDirEntry(
    bytes,
    cursor,
    'README',
    'TXT',
    0x20, // archive attribute (file)
    3, // first cluster
    readMe.length,
  );
  cursor += 32;
  veraCryptTestWriteShortDirEntry(
    bytes,
    cursor,
    'DOCS',
    '',
    0x10, // directory attribute
    4, // first cluster
    0,
  );
  cursor += 32;
  if (zeroLengthFile) {
    veraCryptTestWriteShortDirEntry(
      bytes,
      cursor,
      'EMPTY',
      'TXT',
      0x20, // archive attribute (file)
      0, // first cluster: 0 (no cluster allocated)
      0, // size: 0
    );
    cursor += 32;
  }
  bytes[cursor] = 0x00;
}

void _writeSyntheticFat32Payloads(
  Uint8List bytes, {
  required Uint8List readMe,
  required Uint8List note,
}) {
  final readMeOffset = veraCryptTestClusterToOffset(3);
  for (var i = 0; i < readMe.length; i++) {
    bytes[readMeOffset + i] = readMe[i];
  }
  final docsOffset = veraCryptTestClusterToOffset(4);
  veraCryptTestWriteDotDotEntry(bytes, docsOffset, 4, true);
  veraCryptTestWriteDotDotEntry(
    bytes,
    docsOffset + 32,
    veraCryptTestFat32RootCluster,
    false,
  );
  veraCryptTestWriteShortDirEntry(
    bytes,
    docsOffset + 64,
    'NOTE',
    'TXT',
    0x20, // archive attribute (file)
    5, // first cluster
    note.length,
  );
  bytes[docsOffset + 96] = 0x00;
  final noteOffset = veraCryptTestClusterToOffset(5);
  for (var i = 0; i < note.length; i++) {
    bytes[noteOffset + i] = note[i];
  }
}
