#ifndef RUNNER_SECURE_COMMUNICATION_STORAGE_PROBE_H_
#define RUNNER_SECURE_COMMUNICATION_STORAGE_PROBE_H_

struct SecureCommunicationStorageStatus {
  bool device_key = false;
  bool exact_checkpoint = false;
  bool encrypted_store = false;
};

SecureCommunicationStorageStatus ProbeSecureCommunicationStorage() noexcept;
void RevokeSecureCommunicationRuntime() noexcept;

#endif
