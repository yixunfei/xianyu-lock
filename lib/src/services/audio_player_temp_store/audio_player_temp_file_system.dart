import 'dart:io';

final class AudioPlayerTempFileSystem {
  const AudioPlayerTempFileSystem({this.maxDirectoryDeleteEntries = 96});

  final int maxDirectoryDeleteEntries;

  Future<void> createOrValidatePrivateDirectory(Directory directory) async {
    final type = await FileSystemEntity.type(
      directory.path,
      followLinks: false,
    );
    if (type == FileSystemEntityType.notFound) {
      await directory.create(recursive: true);
      await verifyRealDirectory(
        directory,
        'Audio preview temporary root is not a real directory.',
      );
      return;
    }
    if (type != FileSystemEntityType.directory) {
      throw FileSystemException(
        'Audio preview temporary root is not a real directory.',
        directory.path,
      );
    }
  }

  Future<void> verifyRealDirectory(
    Directory directory,
    String failureMessage,
  ) async {
    final type = await FileSystemEntity.type(
      directory.path,
      followLinks: false,
    );
    if (type != FileSystemEntityType.directory) {
      throw FileSystemException(failureMessage, directory.path);
    }
  }

  Future<void> verifyRegularFilePathLength(
    File file, {
    required int expectedLength,
    required String failureMessage,
  }) async {
    final typeBefore = await FileSystemEntity.type(
      file.path,
      followLinks: false,
    );
    if (typeBefore != FileSystemEntityType.file) {
      throw FileSystemException(failureMessage, file.path);
    }
    final actualLength = await file.length();
    final typeAfter = await FileSystemEntity.type(
      file.path,
      followLinks: false,
    );
    if (typeAfter != FileSystemEntityType.file ||
        actualLength != expectedLength) {
      throw FileSystemException(failureMessage, file.path);
    }
  }

  Future<void> verifyHandleLengthAndPosition(
    RandomAccessFile handle, {
    required int expectedLength,
    required String path,
    required String failureMessage,
  }) async {
    final actualLength = await handle.length();
    final actualPosition = await handle.position();
    if (actualLength != expectedLength || actualPosition != expectedLength) {
      throw FileSystemException(failureMessage, path);
    }
  }

  Future<bool> deleteFileBestEffort(String path) async {
    try {
      final type = await FileSystemEntity.type(path, followLinks: false);
      switch (type) {
        case FileSystemEntityType.notFound:
          return true;
        case FileSystemEntityType.file:
          await File(path).delete();
          return true;
        case FileSystemEntityType.link:
          // Delete only the link entry. Never resolve or overwrite its target.
          await Link(path).delete();
          return true;
        case FileSystemEntityType.directory:
        case FileSystemEntityType.unixDomainSock:
        case FileSystemEntityType.pipe:
          return false;
      }
      return false;
    } on FileSystemException {
      return false;
    }
  }

  Future<void> deleteDirectoryBestEffort(Directory directory) async {
    try {
      final type = await FileSystemEntity.type(
        directory.path,
        followLinks: false,
      );
      if (type == FileSystemEntityType.link) {
        await Link(directory.path).delete();
        return;
      }
      if (type != FileSystemEntityType.directory) {
        return;
      }
      var entryCount = 0;
      await for (final entity in directory.list(followLinks: false)) {
        entryCount += 1;
        if (entryCount > maxDirectoryDeleteEntries) {
          return;
        }
        final childType = await FileSystemEntity.type(
          entity.path,
          followLinks: false,
        );
        switch (childType) {
          case FileSystemEntityType.file:
            await File(entity.path).delete();
          case FileSystemEntityType.link:
            await Link(entity.path).delete();
          case FileSystemEntityType.notFound:
            continue;
          case FileSystemEntityType.directory:
          case FileSystemEntityType.unixDomainSock:
          case FileSystemEntityType.pipe:
            return;
        }
      }
      await directory.delete();
    } on FileSystemException {
      // A live native decoder or another app process may retain a handle.
    }
  }

  Future<void> deleteRootIfEmptyBestEffort(Directory? root) async {
    if (root == null) {
      return;
    }
    try {
      final type = await FileSystemEntity.type(root.path, followLinks: false);
      if (type == FileSystemEntityType.notFound) {
        return;
      }
      if (type == FileSystemEntityType.link) {
        await Link(root.path).delete();
        return;
      }
      if (type != FileSystemEntityType.directory ||
          !await root.list(followLinks: false).isEmpty) {
        return;
      }
      final finalType = await FileSystemEntity.type(
        root.path,
        followLinks: false,
      );
      if (finalType == FileSystemEntityType.link) {
        await Link(root.path).delete();
      } else if (finalType == FileSystemEntityType.directory) {
        await root.delete();
      }
    } on FileSystemException {
      // Another app process may still own a session in this root.
    }
  }

  Future<void> closeHandleBestEffort(RandomAccessFile handle) async {
    try {
      await handle.close();
    } on FileSystemException {
      // Process exit remains the final handle-release fallback.
    }
  }
}
