import 'dart:typed_data';

import 'secure_communication_limits.dart';

final class SecureCommunicationPendingPairingSetup {
  SecureCommunicationPendingPairingSetup({
    required this.revision,
    required Uint8List generation,
    required this.role,
    this.publicCardRecipient = false,
    this.publicCardSender = false,
    Uint8List? localInvitation,
    Uint8List? peerInvitation,
    Uint8List? admission,
  }) : generation = _id(generation, required: true),
       localInvitation = _id(localInvitation ?? Uint8List(16)),
       peerInvitation = _id(peerInvitation ?? Uint8List(16)),
       admission = _id(admission ?? Uint8List(16)) {
    if (!SecureCommunicationLimits.isValidUint64(revision) ||
        revision == 0 ||
        (role != 1 && role != 2) ||
        (publicCardSender &&
            (role != 1 ||
                publicCardRecipient ||
                !hasPeerInvitation ||
                !_sameId(this.peerInvitation, this.generation))) ||
        (publicCardRecipient &&
            (role != 2 ||
                (hasLocalInvitation &&
                    !_sameId(this.localInvitation, this.generation)))) ||
        (hasAdmission && (!hasLocalInvitation || !hasPeerInvitation))) {
      throw const FormatException('Invalid pending pairing state.');
    }
  }

  final int revision;
  final Uint8List generation;
  final int role;
  final bool publicCardRecipient;
  final bool publicCardSender;
  final Uint8List localInvitation;
  final Uint8List peerInvitation;
  final Uint8List admission;

  bool get hasLocalInvitation => localInvitation.any((byte) => byte != 0);
  bool get hasPeerInvitation => peerInvitation.any((byte) => byte != 0);
  bool get hasAdmission => admission.any((byte) => byte != 0);

  static bool _sameId(Uint8List a, Uint8List b) {
    for (var i = 0; i < a.length; i++) {
      if (a[i] != b[i]) return false;
    }
    return true;
  }

  static Uint8List _id(Uint8List value, {bool required = false}) {
    if (value.length != 16 || (required && value.every((byte) => byte == 0))) {
      throw const FormatException('Invalid pending pairing identifier.');
    }
    return Uint8List.fromList(value).asUnmodifiableView();
  }
}
