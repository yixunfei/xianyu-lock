//! SQLCipher-owned return keys. Card bytes, key and receiver capability share
//! the provider checkpoint. No secret key is returned across the native ABI.
use crate::{
    CoordinatedDurableProviderTransaction, DurableCheckpointStore, DurableProviderCoordinator,
    DurableProviderError as Error,
};
use cipher_vault_secure_comm_core::secure_communication::online_contact_card::{
    OnlineCardService, OnlineContactCard, generate_receiver_token, generate_return_key,
};
use cipher_vault_secure_comm_core::secure_communication::{
    DeviceIdentity, PublicCardBurnReason, PublicContactCardV1,
};
use rusqlite::{OptionalExtension, params};
use zeroize::Zeroizing;

pub type OnlineCardRecord = (OnlineContactCard, Zeroizing<Vec<u8>>);

pub fn stage<S: DurableCheckpointStore>(
    transaction: &CoordinatedDurableProviderTransaction<'_, S>,
    identity: &DeviceIdentity,
    card: PublicContactCardV1,
    service: Option<OnlineCardService>,
) -> Result<(), Error> {
    transaction
        .provider()
        .connection()
        .execute("DELETE FROM cvt_online_card", [])?;
    if let Some(service) = service {
        let (private, public) = generate_return_key().map_err(|_| Error::InvalidInput)?;
        let card = OnlineContactCard::create(identity, card, service, public)
            .and_then(|card| card.encode())
            .map_err(|_| Error::InvalidInput)?;
        let token = generate_receiver_token().map_err(|_| Error::InvalidInput)?;
        transaction.provider().connection().execute(
            "INSERT INTO cvt_online_card VALUES (1, ?1, ?2, ?3)",
            params![card, private.as_slice(), token.as_slice()],
        )?;
    }
    Ok(())
}

impl<S: DurableCheckpointStore> DurableProviderCoordinator<S> {
    pub fn read_online_card(
        &self,
        identity: &DeviceIdentity,
    ) -> Result<Option<OnlineCardRecord>, Error> {
        let Some(publication) = self.read_public_card(identity)? else {
            return Ok(None);
        };
        let transaction = self.begin_transaction()?;
        let row = transaction
            .provider()
            .connection()
            .query_row(
                "SELECT card, receiver_token FROM cvt_online_card WHERE singleton=1",
                [],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        Zeroizing::new(row.get::<_, Vec<u8>>(1)?),
                    ))
                },
            )
            .optional()?;
        let result = match row {
            None => None,
            Some((encoded, token)) => {
                let online = OnlineContactCard::decode(&encoded).map_err(|_| Error::Integrity)?;
                if online.card != publication.card || token.len() != 32 {
                    return Err(Error::Integrity);
                }
                Some((online, token))
            }
        };
        transaction.abort()?;
        Ok(result)
    }

    pub fn open_online_return(
        &self,
        identity: &DeviceIdentity,
        entry: [u8; 16],
        slot: u64,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        let (online, _) = self.read_online_card(identity)?.ok_or(Error::Conflict)?;
        let transaction = self.begin_transaction()?;
        let state = transaction
            .provider()
            .load_public_card_state()?
            .ok_or(Error::Conflict)?;
        if state.card_id() != online.card.card_id
            || state.status(entry).map_err(|_| Error::Conflict)?.reason
                != Some(PublicCardBurnReason::Reserved)
        {
            return Err(Error::Conflict);
        }
        let private = transaction.provider().connection().query_row(
            "SELECT private_key FROM cvt_online_card WHERE singleton=1",
            [],
            |row| Ok(Zeroizing::new(row.get::<_, Vec<u8>>(0)?)),
        )?;
        let opened = online
            .open_return(entry, slot, &private, sealed)
            .map_err(|_| Error::Integrity)?;
        transaction.abort()?;
        Ok(opened)
    }
}
