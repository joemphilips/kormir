use std::str::FromStr;

use gloo_utils::format::JsValueSerdeExt;
use nostr::{EventId, JsonUtil, Keys};
use nostr_sdk::Client;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::JsValue;

use kormir::bitcoin::secp256k1::SecretKey;
use kormir::storage::Storage;
use kormir::{Oracle, OracleAnnouncement, OracleAttestation, Readable, Writeable};

/// Encode an OracleAnnouncement as a TLV hex string.
///
/// `ann.encode()` produces raw bytes without the TLV type+length prefix, but
/// the NUT-CTF mint (`read_as_tlv`) expects the full TLV envelope. This helper
/// uses `dlc_messages::ser_impls::write_as_tlv` to produce the correct format.
fn encode_announcement_tlv(ann: &OracleAnnouncement) -> String {
    let mut buf = Vec::new();
    dlc_messages::ser_impls::write_as_tlv(ann, &mut buf)
        .expect("TLV serialization of a valid OracleAnnouncement should not fail");
    hex::encode(buf)
}

use crate::error::JsError;
use crate::models::{Announcement, Attestation, EventData};
use crate::storage::{IndexedDb, NSEC_KEY};

mod error;
mod models;
mod storage;
mod utils;

#[derive(Debug, Clone)]
#[wasm_bindgen]
pub struct Kormir {
    oracle: Oracle<IndexedDb>,
    storage: IndexedDb,
    client: Client,
}

#[wasm_bindgen]
impl Kormir {
    pub async fn new(relays: Vec<String>) -> Result<Kormir, JsError> {
        utils::set_panic_hook();
        let storage = IndexedDb::new().await?;

        let nsec: Option<String> = storage.get_from_indexed_db(NSEC_KEY).await?;
        let nsec: SecretKey = match nsec {
            Some(str) => SecretKey::from_str(&str)?,
            None => {
                let mut entropy: [u8; 32] = [0; 32];
                getrandom::getrandom(&mut entropy).unwrap();

                let nsec = SecretKey::from_slice(&entropy)?;
                storage
                    .save_to_indexed_db(NSEC_KEY, hex::encode(nsec.secret_bytes()))
                    .await?;
                nsec
            }
        };

        let oracle = Oracle::from_signing_key(storage.clone(), nsec)?;

        let client = Client::new(oracle.nostr_keys());
        for relay in &relays {
            client.add_relay(relay.as_str()).await?;
        }
        client.connect().await;

        Ok(Kormir {
            oracle,
            storage,
            client,
        })
    }

    pub async fn restore(str: String) -> Result<(), JsError> {
        let nsec = Keys::parse(&str)?;
        IndexedDb::clear().await?;
        let storage = IndexedDb::new().await?;

        storage
            .save_to_indexed_db(NSEC_KEY, hex::encode(nsec.secret_key().secret_bytes()))
            .await?;

        Ok(())
    }

    pub fn get_public_key(&self) -> String {
        hex::encode(self.oracle.public_key().serialize())
    }

    pub async fn create_enum_event(
        &self,
        event_id: String,
        outcomes: Vec<String>,
        event_maturity_epoch: u32,
        title: String,
        description: String,
    ) -> Result<String, JsError> {
        let ann = self
            .oracle
            .create_enum_event(event_id.clone(), outcomes, event_maturity_epoch)
            .await?;

        let hex = encode_announcement_tlv(&ann);

        log::info!("Created enum event: {hex}");

        let event = kormir::nostr_events::create_announcement_event_with_metadata(
            &self.oracle.nostr_keys(),
            &ann,
            Some(title.as_str()),
            Some(description.as_str()),
        )
        .map_err(|_| JsError::Nostr)?;

        log::debug!("Created nostr event: {}", event.as_json());

        self.storage
            .add_announcement_event_id(event_id, event.id.to_hex())
            .await?;

        log::debug!(
            "Added announcement event id to storage: {}",
            event.id.to_hex()
        );

        if let Err(err) = self.client.send_event(&event).await {
            log::warn!("Failed to publish announcement to Nostr relays: {err}");
        }

        log::trace!("Sent event to nostr");

        Ok(hex)
    }

    pub async fn sign_enum_event(
        &self,
        event_id: String,
        outcome: String,
    ) -> Result<String, JsError> {
        let attestation = self
            .oracle
            .sign_enum_event(event_id.clone(), outcome)
            .await?;

        let event = self
            .storage
            .get_event(event_id.clone())
            .await?
            .ok_or(JsError::NotFound)?;
        let nostr_event_id = EventId::from_hex(&event.announcement_event_id.unwrap()).unwrap();

        let event = kormir::nostr_events::create_attestation_event(
            &self.oracle.nostr_keys(),
            &attestation,
            nostr_event_id,
        )
        .map_err(|_| JsError::Nostr)?;

        self.storage
            .add_attestation_event_id(event_id, event.id.to_hex())
            .await?;

        if let Err(err) = self.client.send_event(&event).await {
            log::warn!("Failed to publish attestation to Nostr relays: {err}");
        }

        Ok(hex::encode(attestation.encode()))
    }

    /// Re-import a previously-created enum announcement into local storage so it
    /// can be signed again on a fresh profile.
    ///
    /// `Kormir.restore(nsec)` clears IndexedDb and re-installs only the oracle
    /// signing key — the per-event nonce *index* persisted at creation time is
    /// gone, so `sign_enum_event` fails with `NotFound`. The announcement TLV hex
    /// (a public protocol artifact, mirrored client-side) carries the committed
    /// nonce point(s); because nonce keys are derived deterministically from the
    /// signing key, the original index is recovered by a bounded scan and the
    /// announcement is re-saved. After this call `sign_enum_event(event_id, …)`
    /// succeeds and produces the same committed-nonce signature the mint expects.
    ///
    /// `announcement_tlv_hex` is the TLV-enveloped hex returned by
    /// `create_enum_event` (and stored by the client). Returns the event_id.
    pub async fn import_enum_event(
        &self,
        announcement_tlv_hex: String,
    ) -> Result<String, JsError> {
        let bytes = hex::decode(announcement_tlv_hex)?;
        let mut cursor = kormir::lightning::io::Cursor::new(&bytes);
        let ann: OracleAnnouncement =
            dlc_messages::ser_impls::read_as_tlv(&mut cursor).map_err(|_| JsError::InvalidArgument)?;

        let event_id = ann.oracle_event.event_id.clone();

        // Non-destructive: if the event is already present in this profile's
        // storage (e.g. created here, or already imported) leave it untouched so
        // a re-import never clobbers a previously-saved attestation. Recovery is
        // only needed when the local store lost the event.
        if self.storage.get_event(event_id.clone()).await?.is_some() {
            return Ok(event_id);
        }

        // 256 indexes is far beyond any realistic per-profile event count while
        // still bounding the scan so a mismatched key fails fast.
        let imported_id = self.oracle.import_announcement(ann, 256).await?;
        Ok(imported_id)
    }

    pub async fn create_numeric_event(
        &self,
        event_id: String,
        num_digits: u16,
        is_signed: bool,
        precision: i32,
        unit: String,
        event_maturity_epoch: u32,
    ) -> Result<String, JsError> {
        let ann = self
            .oracle
            .create_numeric_event(
                event_id.clone(),
                num_digits,
                is_signed,
                precision,
                unit,
                event_maturity_epoch,
            )
            .await?;

        let hex = encode_announcement_tlv(&ann);

        log::info!("Created numeric event: {hex}");

        let event =
            kormir::nostr_events::create_announcement_event(&self.oracle.nostr_keys(), &ann)
                .map_err(|_| JsError::Nostr)?;

        log::debug!("Created nostr event: {}", event.as_json());

        self.storage
            .add_announcement_event_id(event_id, event.id.to_hex())
            .await?;

        log::debug!(
            "Added announcement event id to storage: {}",
            event.id.to_hex()
        );

        if let Err(err) = self.client.send_event(&event).await {
            log::warn!("Failed to publish announcement to Nostr relays: {err}");
        }

        log::trace!("Sent event to nostr");

        Ok(hex)
    }

    pub async fn sign_numeric_event(
        &self,
        event_id: String,
        outcome: i64,
    ) -> Result<String, JsError> {
        let attestation = self
            .oracle
            .sign_numeric_event(event_id.clone(), outcome)
            .await?;

        let event = self
            .storage
            .get_event(event_id.clone())
            .await?
            .ok_or(JsError::NotFound)?;
        let nostr_event_id = EventId::from_hex(&event.announcement_event_id.unwrap()).unwrap();

        let event = kormir::nostr_events::create_attestation_event(
            &self.oracle.nostr_keys(),
            &attestation,
            nostr_event_id,
        )
        .map_err(|_| JsError::Nostr)?;

        self.storage
            .add_attestation_event_id(event_id, event.id.to_hex())
            .await?;

        if let Err(err) = self.client.send_event(&event).await {
            log::warn!("Failed to publish attestation to Nostr relays: {err}");
        }

        Ok(hex::encode(attestation.encode()))
    }

    pub async fn list_events(&self) -> Result<JsValue /* Vec<EventData> */, JsError> {
        let data = self.storage.list_events().await?;
        let events = data.into_iter().map(EventData::from).collect::<Vec<_>>();

        Ok(JsValue::from_serde(&events)?)
    }

    pub async fn decode_announcement(str: String) -> Result<Announcement, JsError> {
        let bytes = hex::decode(str)?;
        let mut cursor = kormir::lightning::io::Cursor::new(&bytes);
        let ann = OracleAnnouncement::read(&mut cursor)?;
        Ok(ann.into())
    }

    pub async fn decode_attestation(str: String) -> Result<Attestation, JsError> {
        let bytes = hex::decode(str)?;
        let mut cursor = kormir::lightning::io::Cursor::new(&bytes);
        let attestation = OracleAttestation::read(&mut cursor)?;
        Ok(attestation.into())
    }
}
