import 'file_send_record_store.dart';

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'send_record_support.dart';

Future<void> main(List<String> arguments) async {
  final lines = stdin.transform(utf8.decoder).transform(const LineSplitter());
  final commands = StreamIterator(lines);
  RandomAccessFile? lock;
  try {
    if (arguments[0] == 'lock') {
      lock = await File('${arguments[1]}.lock').open(mode: FileMode.append);
      await lock.lock(FileLock.exclusive);
      stdout.writeln('locked');
    } else {
      stdout.writeln('ready');
      if (!await commands.moveNext()) return;
      final store = FileSecureCommunicationSendRecordStore(arguments[1]);
      try {
        await store.write(
          recordFixture(logicalId: arguments[2], attemptId: arguments[3]),
        );
        stdout.writeln('claimed');
      } on Object {
        stdout.writeln('rejected');
      }
    }
    await commands.moveNext();
  } finally {
    await lock?.close();
    await commands.cancel();
  }
}
