import 'dart:ffi';

import 'secure_communication_native_abi_identity.dart';
import 'secure_communication_native_abi_mls.dart';

const _cryptoNativeAssetId =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

@Native<Uint32 Function()>(
  symbol: 'cvt_secure_communication_abi_version',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationAbiVersion();

@Native<Uint64 Function()>(
  symbol: 'cvt_secure_communication_capabilities',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationCapabilities();

@Native<Uint64 Function()>(
  symbol: 'cvt_secure_communication_known_capabilities',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationKnownCapabilities();

@Native<Uint32 Function()>(
  symbol: 'cvt_secure_communication_known_invitation_verification_flags',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationKnownInvitationVerificationFlags();

@Native<Uint64 Function()>(
  symbol: 'cvt_secure_communication_mls_provider_snapshot_max_bytes',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsProviderSnapshotMaxBytes();

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationIdentityCreateRequestV1>,
    Pointer<CvtSecureCommunicationIdentityCreateResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_identity_create',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationIdentityCreate(
  Pointer<CvtSecureCommunicationIdentityCreateRequestV1> request,
  Pointer<CvtSecureCommunicationIdentityCreateResultV1> result,
);

@Native<
  Int32 Function(Pointer<CvtSecureCommunicationIdentityDestroyRequestV1>)
>(
  symbol: 'cvt_secure_communication_identity_destroy',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationIdentityDestroy(
  Pointer<CvtSecureCommunicationIdentityDestroyRequestV1> request,
);

@Native<Int32 Function(Pointer<CvtSecureCommunicationIdentityExportRequestV1>)>(
  symbol: 'cvt_secure_communication_identity_export_certificate',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationIdentityExportCertificate(
  Pointer<CvtSecureCommunicationIdentityExportRequestV1> request,
);

@Native<Int32 Function(Pointer<CvtSecureCommunicationIdentityExportRequestV1>)>(
  symbol: 'cvt_secure_communication_identity_export_root_public_key',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationIdentityExportRootPublicKey(
  Pointer<CvtSecureCommunicationIdentityExportRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationInvitationCreateRequestV1>,
    Pointer<CvtSecureCommunicationInvitationCreateResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_invitation_create',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationInvitationCreate(
  Pointer<CvtSecureCommunicationInvitationCreateRequestV1> request,
  Pointer<CvtSecureCommunicationInvitationCreateResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationInvitationVerifyRequestV1>,
    Pointer<CvtSecureCommunicationInvitationVerificationResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_invitation_verify',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationInvitationVerify(
  Pointer<CvtSecureCommunicationInvitationVerifyRequestV1> request,
  Pointer<CvtSecureCommunicationInvitationVerificationResultV1> result,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationInvitationTrustedVerifyRequestV1>,
    Pointer<CvtSecureCommunicationInvitationVerificationResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_invitation_verify_trusted',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationInvitationVerifyTrusted(
  Pointer<CvtSecureCommunicationInvitationTrustedVerifyRequestV1> request,
  Pointer<CvtSecureCommunicationInvitationVerificationResultV1> result,
);

@Native<
  Int32 Function(Pointer<CvtSecureCommunicationInvitationDestroyRequestV1>)
>(
  symbol: 'cvt_secure_communication_invitation_destroy',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationInvitationDestroy(
  Pointer<CvtSecureCommunicationInvitationDestroyRequestV1> request,
);

@Native<
  Int32 Function(
    Pointer<CvtSecureCommunicationCapsuleInspectRequestV1>,
    Pointer<CvtSecureCommunicationCapsuleInspectionResultV1>,
  )
>(
  symbol: 'cvt_secure_communication_capsule_inspect',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationCapsuleInspect(
  Pointer<CvtSecureCommunicationCapsuleInspectRequestV1> request,
  Pointer<CvtSecureCommunicationCapsuleInspectionResultV1> result,
);

@Native<Uint8 Function()>(
  symbol: 'cvt_secure_communication_mls_provider_available',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationMlsProviderAvailable();

@Native<Uint8 Function()>(
  symbol: 'cvt_secure_communication_software_ephemeral_available',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationSoftwareEphemeralAvailable();

@Native<Uint32 Function()>(
  symbol: 'cvt_secure_communication_ephemeral_abi_version',
  assetId: _cryptoNativeAssetId,
)
external int cvtSecureCommunicationEphemeralAbiVersion();
