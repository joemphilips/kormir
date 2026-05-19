use dlc_messages::oracle_msgs::{OracleAnnouncement, OracleAttestation};
use lightning::util::ser::Writeable;
use nostr::event::Error;
use nostr::{Event, EventBuilder, EventId, Keys, Kind, Tag, TagKind};

/// Creates an Oracle Attestation event for nostr.
pub fn create_announcement_event(
    keys: &Keys,
    announcement: &OracleAnnouncement,
) -> Result<Event, Error> {
    create_announcement_event_with_metadata(keys, announcement, None, None)
}

/// Creates an Oracle Announcement event for nostr with NIP-88 metadata tags.
pub fn create_announcement_event_with_metadata(
    keys: &Keys,
    announcement: &OracleAnnouncement,
    title: Option<&str>,
    description: Option<&str>,
) -> Result<Event, Error> {
    let content = announcement.encode();
    let mut builder = EventBuilder::new(Kind::Custom(88), base64::encode(content));

    if let Some(title) = title.filter(|value| !value.is_empty()) {
        builder = builder.tag(Tag::custom(TagKind::Title, [title]));
    }
    if let Some(description) = description.filter(|value| !value.is_empty()) {
        builder = builder.tag(Tag::custom(TagKind::Description, [description]));
    }

    let event = builder.build(keys.public_key).sign_with_keys(keys)?;
    Ok(event)
}

/// Creates an Oracle Attestation event for nostr.
pub fn create_attestation_event(
    keys: &Keys,
    attestation: &OracleAttestation,
    event_id: EventId,
) -> Result<Event, Error> {
    let content = attestation.encode();
    let event = EventBuilder::new(Kind::Custom(89), base64::encode(content))
        .tag(Tag::event(event_id))
        .build(keys.public_key)
        .sign_with_keys(keys)?;
    Ok(event)
}
