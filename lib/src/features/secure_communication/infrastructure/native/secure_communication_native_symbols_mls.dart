import 'dart:ffi';

import 'secure_communication_native_abi_mls.dart';

const _cryptoNativeAssetId =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionCreateRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionCreateResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_create',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionCreate(
  Pointer<CvtSecureCommunicationMlsSessionCreateRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionCreateResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionCreateRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionCreateResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_ephemeral_session_create',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsEphemeralSessionCreate(
  Pointer<CvtSecureCommunicationMlsSessionCreateRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionCreateResultV1> result,
);

@Native<
  Int32 Function(Pointer<CvtSecureCommunicationMlsSessionDestroyRequestV1>)
>(
  symbol: 'cvt_secure_communication_mls_session_destroy',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionDestroy(
  Pointer<CvtSecureCommunicationMlsSessionDestroyRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionStatusRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionStatusResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_status',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionStatus(
  Pointer<CvtSecureCommunicationMlsSessionStatusRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionStatusResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionKeyPackageExportRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionKeyPackageExportResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_key_package_export',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionKeyPackageExport(
  Pointer<CvtSecureCommunicationMlsSessionKeyPackageExportRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionKeyPackageExportResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionBootstrapPrepareRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionBootstrapPrepareResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_bootstrap_prepare',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionBootstrapPrepare(
  Pointer<CvtSecureCommunicationMlsSessionBootstrapPrepareRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionBootstrapPrepareResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionBootstrapJoinRequestV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_bootstrap_join',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionBootstrapJoin(
  Pointer<CvtSecureCommunicationMlsSessionBootstrapJoinRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionBootstrapAckPrepareRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionBootstrapAckPrepareResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_bootstrap_ack_prepare',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionBootstrapAckPrepare(
  Pointer<CvtSecureCommunicationMlsSessionBootstrapAckPrepareRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionBootstrapAckPrepareResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionBootstrapAckConfirmRequestV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_bootstrap_ack_confirm',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionBootstrapAckConfirm(
  Pointer<CvtSecureCommunicationMlsSessionBootstrapAckConfirmRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionBootstrapAckReceiveRequestV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_bootstrap_ack_receive',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionBootstrapAckReceive(
  Pointer<CvtSecureCommunicationMlsSessionBootstrapAckReceiveRequestV1> request,
);

@Native<Int32 Function(Pointer<CvtSecureCommunicationMlsSessionSendRequestV1>)>(
  symbol: 'cvt_secure_communication_mls_session_send',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionSend(
  Pointer<CvtSecureCommunicationMlsSessionSendRequestV1> request,
);

@Native<
  Int32 Function(Pointer<CvtSecureCommunicationMlsSessionReceiveRequestV1>)
>(
  symbol: 'cvt_secure_communication_mls_session_receive',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionReceive(
  Pointer<CvtSecureCommunicationMlsSessionReceiveRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionSendProtectedRequestV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_send_protected',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionSendProtected(
  Pointer<CvtSecureCommunicationMlsSessionSendProtectedRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionReceiveProtectedRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionReceiveProtectedResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_receive_protected',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionReceiveProtected(
  Pointer<CvtSecureCommunicationMlsSessionReceiveProtectedRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionReceiveProtectedResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionCommitPrepareRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionCommitPrepareResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_commit_prepare',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionCommitPrepare(
  Pointer<CvtSecureCommunicationMlsSessionCommitPrepareRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionCommitPrepareResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionCommitConfirmRequestV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_commit_confirm',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionCommitConfirm(
  Pointer<CvtSecureCommunicationMlsSessionCommitConfirmRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionCommitReceiveRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionCommitReceiveResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_commit_receive',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionCommitReceive(
  Pointer<CvtSecureCommunicationMlsSessionCommitReceiveRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionCommitReceiveResultV1> result,
);

@Native<
  Int32 Function(Pointer<CvtSecureCommunicationMlsSessionCommitAckRequestV1>)
>(
  symbol: 'cvt_secure_communication_mls_session_commit_ack',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionCommitAck(
  Pointer<CvtSecureCommunicationMlsSessionCommitAckRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionCommitAckPrepareRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionCommitAckPrepareResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_commit_ack_prepare',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionCommitAckPrepare(
  Pointer<CvtSecureCommunicationMlsSessionCommitAckPrepareRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionCommitAckPrepareResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionCommitAckConfirmRequestV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_commit_ack_confirm',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionCommitAckConfirm(
  Pointer<CvtSecureCommunicationMlsSessionCommitAckConfirmRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionSnapshotExportRequestV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_snapshot_export',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionSnapshotExport(
  Pointer<CvtSecureCommunicationMlsSessionSnapshotExportRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsSessionRestoreRequestV1>,
    Pointer<CvtSecureCommunicationMlsSessionRestoreResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_session_restore',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsSessionRestore(
  Pointer<CvtSecureCommunicationMlsSessionRestoreRequestV1> request,
  Pointer<CvtSecureCommunicationMlsSessionRestoreResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsProviderSnapshotExportRequestV1>,
    Pointer<CvtSecureCommunicationMlsProviderSnapshotExportResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_provider_snapshot_export',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsProviderSnapshotExport(
  Pointer<CvtSecureCommunicationMlsProviderSnapshotExportRequestV1> request,
  Pointer<CvtSecureCommunicationMlsProviderSnapshotExportResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationMlsProviderSnapshotRestoreRequestV1>,
    Pointer<CvtSecureCommunicationMlsProviderSnapshotRestoreResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_mls_provider_snapshot_restore',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsProviderSnapshotRestore(
  Pointer<CvtSecureCommunicationMlsProviderSnapshotRestoreRequestV1> request,
  Pointer<CvtSecureCommunicationMlsProviderSnapshotRestoreResultV1> result,
);
