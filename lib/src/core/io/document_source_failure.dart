/// Safe failure reasons returned by a document picker or its reader.
enum DocumentSourceFailure implements Exception {
  documentAccessDenied,
  pickerUnavailable,
  pickerBusy,
  pickerTimedOut,
  invalidSelection,
  wrongType,
  readFailed,
  readTimedOut,
  cacheUnavailable,
  empty,
  tooLarge,
  changed,
}
