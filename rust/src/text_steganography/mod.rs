//! Text-steganography integer core and authenticated Phase 3 session.
//!
//! The rank APIs remain available for protocol tests but return unauthenticated values. Product
//! callers should use [`AuthenticatedSession`], which keeps rank values internal and only releases
//! plaintext after the fixed frame and ordinary-tail checks succeed.

mod authenticated_session;
mod cvc1;
mod distribution;
mod ffi;
mod frame;
mod jobs;
mod operation;
mod prelude;
mod public_identity;
mod resource;
mod rewrite;
mod session;
mod slots;
mod sparse_coupling;

pub use authenticated_session::{
    AuthenticatedDecodeResult, AuthenticatedEncodeResult, AuthenticatedSession,
    AuthenticatedSessionError,
};
pub use frame::{BucketId, FrameError};
pub use prelude::PreludeError;
pub use resource::{
    BUNDLED_RESOURCE_SHA256, LONGFORM_POLICY_ID, LONGFORM_PROFILE_ID, LONGFORM_RESOURCE_SHA256,
    POLICY_ID, PROFILE_ID, Resource, ResourceError, TextSteganographyProfileId,
};
pub use rewrite::CarrierError;
pub use session::{DecodeResult, DocumentSamplingKey, EncodeResult, RankCodec, SessionError};

pub const MAX_RANK_CANDIDATES: u64 = 1_u64 << 48;
