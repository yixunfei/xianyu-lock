import 'dart:ffi';

import 'secure_communication_native_abi_identity.dart';
import 'secure_communication_native_abi_durable_job.dart';

const _cryptoNativeAssetId =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

@Native<Uint32 Function()>(
  symbol: 'cvt_secure_communication_durable_identity_abi_version',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableIdentityAbiVersion();

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableIdentityCreateRequestV1>,
    Pointer<CvtSecureCommunicationDurableIdentityResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_identity_create',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableIdentityCreate(
  Pointer<CvtSecureCommunicationDurableIdentityCreateRequestV1> request,
  Pointer<CvtSecureCommunicationDurableIdentityResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableIdentityRecoverRequestV1>,
    Pointer<CvtSecureCommunicationDurableIdentityResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_identity_recover',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableIdentityRecover(
  Pointer<CvtSecureCommunicationDurableIdentityRecoverRequestV1> request,
  Pointer<CvtSecureCommunicationDurableIdentityResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableIdentityRequestV1>,
    Pointer<CvtSecureCommunicationDurableIdentityResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_identity_inspect',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableIdentityInspect(
  Pointer<CvtSecureCommunicationDurableIdentityRequestV1> request,
  Pointer<CvtSecureCommunicationDurableIdentityResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableIdentityRotateRequestV1>,
    Pointer<CvtSecureCommunicationDurableIdentityResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_identity_rotate',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableIdentityRotate(
  Pointer<CvtSecureCommunicationDurableIdentityRotateRequestV1> request,
  Pointer<CvtSecureCommunicationDurableIdentityResultV1> result,
);

@Native<
  Int32 Function(Pointer<CvtSecureCommunicationDurableIdentityRequestV1>)
>(
  symbol: 'cvt_secure_communication_durable_identity_close',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableIdentityClose(
  Pointer<CvtSecureCommunicationDurableIdentityRequestV1> request,
);

@Native<Uint32 Function()>(
  symbol: 'cvt_secure_communication_durable_pairing_abi_version',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurablePairingAbiVersion();

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableInvitationBindRequestV1>,
    Pointer<CvtSecureCommunicationDurablePairingResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_pairing_invitation_bind',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurablePairingInvitationBind(
  Pointer<CvtSecureCommunicationDurableInvitationBindRequestV1> request,
  Pointer<CvtSecureCommunicationDurablePairingResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableInvitationRecoverRequestV1>,
    Pointer<CvtSecureCommunicationDurablePairingResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_pairing_invitation_recover',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurablePairingInvitationRecover(
  Pointer<CvtSecureCommunicationDurableInvitationRecoverRequestV1> request,
  Pointer<CvtSecureCommunicationDurablePairingResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurablePeerAdmitRequestV1>,
    Pointer<CvtSecureCommunicationDurablePairingResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_pairing_peer_admit',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurablePairingPeerAdmit(
  Pointer<CvtSecureCommunicationDurablePeerAdmitRequestV1> request,
  Pointer<CvtSecureCommunicationDurablePairingResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableAdmissionRecoverRequestV1>,
    Pointer<CvtSecureCommunicationDurablePairingResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_pairing_admission_recover',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurablePairingAdmissionRecover(
  Pointer<CvtSecureCommunicationDurableAdmissionRecoverRequestV1> request,
  Pointer<CvtSecureCommunicationDurablePairingResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurablePairingInspectRequestV1>,
    Pointer<CvtSecureCommunicationDurablePairingResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_pairing_inspect',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurablePairingInspect(
  Pointer<CvtSecureCommunicationDurablePairingInspectRequestV1> request,
  Pointer<CvtSecureCommunicationDurablePairingResultV1> result,
);

@Native<
  Int32 Function(Pointer<CvtSecureCommunicationDurablePairingDestroyRequestV1>)
>(
  symbol: 'cvt_secure_communication_durable_pairing_destroy',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurablePairingDestroy(
  Pointer<CvtSecureCommunicationDurablePairingDestroyRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableJobStartRequestV1>,
    Pointer<CvtSecureCommunicationDurableJobStartResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_job_start',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableJobStart(
  Pointer<CvtSecureCommunicationDurableJobStartRequestV1> request,
  Pointer<CvtSecureCommunicationDurableJobStartResultV1> result,
);

@Native<Uint32 Function()>(
  symbol: 'cvt_secure_communication_durable_job_abi_version',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableJobAbiVersion();

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableJobRequestV1>,
    Pointer<CvtSecureCommunicationDurableJobPollResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_job_poll',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableJobPoll(
  Pointer<CvtSecureCommunicationDurableJobRequestV1> request,
  Pointer<CvtSecureCommunicationDurableJobPollResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableJobRequestV1>,
    Pointer<CvtSecureCommunicationDurableJobCancelResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_job_cancel',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableJobCancel(
  Pointer<CvtSecureCommunicationDurableJobRequestV1> request,
  Pointer<CvtSecureCommunicationDurableJobCancelResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationDurableJobTakeResultRequestV1>,
    Pointer<CvtSecureCommunicationDurableJobTakeResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_durable_job_take_result',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableJobTakeResult(
  Pointer<CvtSecureCommunicationDurableJobTakeResultRequestV1> request,
  Pointer<CvtSecureCommunicationDurableJobTakeResultV1> result,
);

@Native<Int32 Function(Pointer<CvtSecureCommunicationDurableJobRequestV1>)>(
  symbol: 'cvt_secure_communication_durable_job_destroy',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationDurableJobDestroy(
  Pointer<CvtSecureCommunicationDurableJobRequestV1> request,
);
