use super::*;

/// Stage every ciphertext before changing the session. A failed decrypt,
/// allocation or encryption must leave the old credential fully usable.
pub(super) fn rotate(state: &mut VaultState, root: &SecureRegion) -> NativeResult {
    let next_envelope_key = crypto::random_key_region()?;
    let key = crypto::random_key_region()?;
    let mut records = state.records.clone();
    for record in &mut records {
        let (secret, _) = crypto::decrypt_record_password(
            &state.container.suite,
            &state.view_key,
            &state.container.vault_id,
            &record.id,
            record.revision,
            &record.password_nonce,
            &record.password_ciphertext,
        )?;
        let encrypted = crypto::encrypt_record_password(
            &state.container.suite,
            &key,
            &state.container.vault_id,
            &record.id,
            record.revision,
            secret,
        );
        let _ = protected_secret::destroy(secret);
        let (nonce, ciphertext) = encrypted?;
        record.password_nonce = nonce;
        record.password_ciphertext = ciphertext;
    }
    let slot = crypto::encrypt_slot(
        &state.container.suite,
        root,
        &key,
        &state.container.vault_id,
        &state.container.salt,
        state.container.kdf,
        state.active_view,
        state.container.format_revision,
        state.container.password_normalization,
    )?;
    let outer_slot = state
        .envelope
        .wrap_root(&state.container, root, state.active_view)?;
    state.container.slots[state.active_view] = slot;
    state.envelope.wrap_keys[state.active_view] = outer_slot;
    state.envelope.replace_key(next_envelope_key)?;
    state.view_key = key;
    state.records = records;
    state.credential_dirty = true;
    state.data_dirty = true;
    state.sealed_cache = None;
    Ok(())
}
