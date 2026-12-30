//! Bounded packet codecs for Minecraft 26.4 configuration negotiation.
//!
//! Registry NBT payloads are kept opaque here. This module validates framing
//! and size limits without pretending to synthesize vanilla registry data.

use std::collections::HashSet;

use crate::network::PacketBuffer;
use crate::protocol::PacketCodecError;

const MAX_STRING_BYTES: usize = 32_767;
const MAX_KNOWN_PACKS: usize = 64;
const MAX_FEATURES: usize = 1_024;
const MAX_REGISTRIES: usize = 1_024;
const MAX_REGISTRY_ENTRIES: usize = 65_536;
const MAX_NBT_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONFIGURATION_PACKET_BYTES: usize = 4 * 1024 * 1024;
const MAX_TAGS_PER_REGISTRY: usize = 16_384;
const MAX_TAG_ENTRIES: usize = 65_536;

/// A resource-pack tuple used by known-pack negotiation.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct KnownPackEntry {
    /// Pack namespace.
    pub namespace: String,
    /// Pack identifier.
    pub id: String,
    /// Exact pack version.
    pub version: String,
}

impl KnownPackEntry {
    fn validate(&self) -> Result<(), PacketCodecError> {
        validate_string(&self.namespace)?;
        validate_string(&self.id)?;
        validate_string(&self.version)?;
        if self.namespace.is_empty() || self.id.is_empty() || self.version.is_empty() {
            return Err(PacketCodecError::InvalidField);
        }
        Ok(())
    }

    fn encode_into(&self, buffer: &mut PacketBuffer) -> Result<(), PacketCodecError> {
        self.validate()?;
        buffer.try_write_string(&self.namespace)?;
        buffer.try_write_string(&self.id)?;
        buffer.try_write_string(&self.version)?;
        Ok(())
    }

    fn decode_from(buffer: &mut PacketBuffer) -> Result<Self, PacketCodecError> {
        let entry = Self {
            namespace: buffer.read_string(MAX_STRING_BYTES)?,
            id: buffer.read_string(MAX_STRING_BYTES)?,
            version: buffer.read_string(MAX_STRING_BYTES)?,
        };
        entry.validate()?;
        Ok(entry)
    }
}

/// Known-pack list. The wire format is identical in both directions.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KnownPacksPacket {
    /// Packs known by the sender.
    pub entries: Vec<KnownPackEntry>,
}

impl KnownPacksPacket {
    /// Encodes the list with the upstream maximum of 64 entries.
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        validate_packs(&self.entries)?;
        let mut buffer = PacketBuffer::new();
        buffer.write_varint(self.entries.len() as i32);
        for entry in &self.entries {
            entry.encode_into(&mut buffer)?;
            ensure_packet_size(&buffer)?;
        }
        Ok(buffer.as_bytes().to_vec())
    }

    /// Decodes the list and rejects trailing bytes and duplicate entries.
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        if bytes.len() > MAX_CONFIGURATION_PACKET_BYTES {
            return Err(PacketCodecError::InvalidField);
        }
        let mut buffer = PacketBuffer::from_bytes(bytes.to_vec());
        let count = read_count(&mut buffer, MAX_KNOWN_PACKS)?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            entries.push(KnownPackEntry::decode_from(&mut buffer)?);
        }
        validate_packs(&entries)?;
        finish(&buffer, Self { entries })
    }
}

/// Clientbound request listing the known packs supported by the server.
pub type SelectKnownPacksPacket = KnownPacksPacket;
/// Serverbound response listing the packs available to the client.
pub type ClientSelectKnownPacksPacket = KnownPacksPacket;

/// Update-enabled-features configuration packet.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct UpdateEnabledFeaturesPacket {
    /// Namespaced feature identifiers enabled for this connection.
    pub features: Vec<String>,
}

impl UpdateEnabledFeaturesPacket {
    /// Encodes a feature list with a maximum of 1024 entries.
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        validate_unique_strings(&self.features, MAX_FEATURES)?;
        let mut buffer = PacketBuffer::new();
        buffer.write_varint(self.features.len() as i32);
        for feature in &self.features {
            buffer.try_write_string(feature)?;
            ensure_packet_size(&buffer)?;
        }
        Ok(buffer.as_bytes().to_vec())
    }

    /// Decodes the list and rejects duplicates and trailing bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, PacketCodecError> {
        if bytes.len() > MAX_CONFIGURATION_PACKET_BYTES {
            return Err(PacketCodecError::InvalidField);
        }
        let mut buffer = PacketBuffer::from_bytes(bytes.to_vec());
        let count = read_count(&mut buffer, MAX_FEATURES)?;
        let mut features = Vec::with_capacity(count);
        for _ in 0..count {
            features.push(buffer.read_string(MAX_STRING_BYTES)?);
        }
        validate_unique_strings(&features, MAX_FEATURES)?;
        finish(&buffer, Self { features })
    }
}

/// One entry inside a dynamic registry packet.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryDataEntry {
    /// Namespaced entry identifier.
    pub id: String,
    /// Complete serialized NBT root tag. None means the client supplies vanilla data from a known pack.
    pub data: Option<Vec<u8>>,
}

/// Dynamic registry payload sent during configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryDataPacket {
    /// Namespaced registry identifier.
    pub registry_id: String,
    /// Entries in exact registry order.
    pub entries: Vec<RegistryDataEntry>,
}

impl RegistryDataPacket {
    /// Encodes registry entries using the optional-NBT boolean presence prefix.
    ///
    /// The NBT document is accepted as already serialized bytes; this codec does
    /// not manufacture missing vanilla data or infer registry entry order.
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        validate_string(&self.registry_id)?;
        if self.registry_id.is_empty() || self.entries.len() > MAX_REGISTRY_ENTRIES {
            return Err(PacketCodecError::InvalidField);
        }
        let mut buffer = PacketBuffer::new();
        buffer.try_write_string(&self.registry_id)?;
        buffer.write_varint(self.entries.len() as i32);
        let mut identifiers = HashSet::with_capacity(self.entries.len());
        for entry in &self.entries {
            validate_string(&entry.id)?;
            if entry.id.is_empty() || !identifiers.insert(entry.id.as_str()) {
                return Err(PacketCodecError::InvalidField);
            }
            buffer.try_write_string(&entry.id)?;
            match &entry.data {
                None => buffer.write_bool(false),
                Some(data) => {
                    if data.is_empty() || data.len() > MAX_NBT_BYTES || !matches!(data[0], 1..=12) {
                        return Err(PacketCodecError::InvalidField);
                    }
                    buffer.write_bool(true);
                    buffer.write_bytes(data);
                }
            }
            ensure_packet_size(&buffer)?;
        }
        Ok(buffer.as_bytes().to_vec())
    }
}

/// One named tag inside a registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryTag {
    /// Tag identifier.
    pub identifier: String,
    /// Numeric registry entry IDs contained in this tag.
    pub entries: Vec<i32>,
}

/// Tags belonging to one registry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryTags {
    /// Registry identifier.
    pub registry: String,
    /// Tags belonging to this registry.
    pub tags: Vec<RegistryTag>,
}

/// Registry tag update packet.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TagsPacket {
    /// Tag collections grouped by registry.
    pub registries: Vec<RegistryTags>,
}

impl TagsPacket {
    /// Encodes tags using VarInt lists and strict bounds checks.
    pub fn encode(&self) -> Result<Vec<u8>, PacketCodecError> {
        if self.registries.len() > MAX_REGISTRIES {
            return Err(PacketCodecError::InvalidField);
        }
        let mut buffer = PacketBuffer::new();
        buffer.write_varint(self.registries.len() as i32);
        let mut registry_ids = HashSet::with_capacity(self.registries.len());
        for registry in &self.registries {
            validate_string(&registry.registry)?;
            if registry.registry.is_empty()
                || !registry_ids.insert(registry.registry.as_str())
                || registry.tags.len() > MAX_TAGS_PER_REGISTRY
            {
                return Err(PacketCodecError::InvalidField);
            }
            buffer.try_write_string(&registry.registry)?;
            buffer.write_varint(registry.tags.len() as i32);
            let mut tag_ids = HashSet::with_capacity(registry.tags.len());
            for tag in &registry.tags {
                validate_string(&tag.identifier)?;
                if tag.identifier.is_empty()
                    || !tag_ids.insert(tag.identifier.as_str())
                    || tag.entries.len() > MAX_TAG_ENTRIES
                    || tag.entries.iter().any(|entry| *entry < 0)
                {
                    return Err(PacketCodecError::InvalidField);
                }
                buffer.try_write_string(&tag.identifier)?;
                buffer.write_varint(tag.entries.len() as i32);
                for entry in &tag.entries {
                    buffer.write_varint(*entry);
                    ensure_packet_size(&buffer)?;
                }
            }
        }
        Ok(buffer.as_bytes().to_vec())
    }
}

fn validate_packs(entries: &[KnownPackEntry]) -> Result<(), PacketCodecError> {
    if entries.len() > MAX_KNOWN_PACKS {
        return Err(PacketCodecError::InvalidField);
    }
    let mut unique = HashSet::with_capacity(entries.len());
    for entry in entries {
        entry.validate()?;
        if !unique.insert(entry) {
            return Err(PacketCodecError::InvalidField);
        }
    }
    Ok(())
}

fn validate_unique_strings(values: &[String], maximum: usize) -> Result<(), PacketCodecError> {
    if values.len() > maximum {
        return Err(PacketCodecError::InvalidField);
    }
    let mut unique = HashSet::with_capacity(values.len());
    for value in values {
        validate_string(value)?;
        if value.is_empty() || !unique.insert(value.as_str()) {
            return Err(PacketCodecError::InvalidField);
        }
    }
    Ok(())
}

fn validate_string(value: &str) -> Result<(), PacketCodecError> {
    if value.len() > MAX_STRING_BYTES {
        return Err(PacketCodecError::InvalidField);
    }
    Ok(())
}

fn read_count(buffer: &mut PacketBuffer, maximum: usize) -> Result<usize, PacketCodecError> {
    let count = buffer.read_varint()?;
    if count < 0 || count as usize > maximum {
        return Err(PacketCodecError::InvalidField);
    }
    Ok(count as usize)
}

fn ensure_packet_size(buffer: &PacketBuffer) -> Result<(), PacketCodecError> {
    if buffer.as_bytes().len() > MAX_CONFIGURATION_PACKET_BYTES {
        Err(PacketCodecError::InvalidField)
    } else {
        Ok(())
    }
}

fn finish<T>(buffer: &PacketBuffer, value: T) -> Result<T, PacketCodecError> {
    if buffer.remaining() == 0 {
        Ok(value)
    } else {
        Err(PacketCodecError::TrailingBytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn core_pack() -> KnownPackEntry {
        KnownPackEntry {
            namespace: "minecraft".to_owned(),
            id: "core".to_owned(),
            version: "26.4.1".to_owned(),
        }
    }

    #[test]
    fn known_pack_request_and_response_round_trip_exactly() {
        let packet = KnownPacksPacket {
            entries: vec![core_pack()],
        };
        let bytes = packet.encode().unwrap();
        assert_eq!(bytes[0], 1);
        assert_eq!(KnownPacksPacket::decode(&bytes).unwrap(), packet);
    }

    #[test]
    fn known_pack_encoder_rejects_duplicates_and_decoder_rejects_trailing_bytes() {
        let duplicate = KnownPacksPacket {
            entries: vec![core_pack(), core_pack()],
        };
        assert_eq!(duplicate.encode(), Err(PacketCodecError::InvalidField));

        let mut bytes = KnownPacksPacket {
            entries: vec![core_pack()],
        }
        .encode()
        .unwrap();
        bytes.push(0);
        assert_eq!(
            KnownPacksPacket::decode(&bytes),
            Err(PacketCodecError::TrailingBytes)
        );
    }

    #[test]
    fn features_round_trip_and_reject_duplicates() {
        let packet = UpdateEnabledFeaturesPacket {
            features: vec!["minecraft:vanilla".to_owned()],
        };
        assert_eq!(
            UpdateEnabledFeaturesPacket::decode(&packet.encode().unwrap()).unwrap(),
            packet
        );
        assert_eq!(
            UpdateEnabledFeaturesPacket {
                features: vec![
                    "minecraft:vanilla".to_owned(),
                    "minecraft:vanilla".to_owned(),
                ],
            }
            .encode(),
            Err(PacketCodecError::InvalidField)
        );
    }

    #[test]
    fn registry_data_encodes_optional_nbt_with_boolean_presence() {
        let packet = RegistryDataPacket {
            registry_id: "minecraft:dimension_type".to_owned(),
            entries: vec![
                RegistryDataEntry {
                    id: "minecraft:overworld".to_owned(),
                    data: Some(vec![10, 0, 0, 0]),
                },
                RegistryDataEntry {
                    id: "example:missing".to_owned(),
                    data: None,
                },
            ],
        };
        let bytes = packet.encode().unwrap();
        assert!(bytes.windows(5).any(|window| window == [1, 10, 0, 0, 0]));
        assert_eq!(bytes.last(), Some(&0));
    }

    #[test]
    fn registry_and_tags_reject_duplicate_ids_and_invalid_values() {
        let duplicate = RegistryDataPacket {
            registry_id: "minecraft:biome".to_owned(),
            entries: vec![
                RegistryDataEntry {
                    id: "minecraft:plains".to_owned(),
                    data: None,
                },
                RegistryDataEntry {
                    id: "minecraft:plains".to_owned(),
                    data: None,
                },
            ],
        };
        assert_eq!(duplicate.encode(), Err(PacketCodecError::InvalidField));

        let invalid_tag = TagsPacket {
            registries: vec![RegistryTags {
                registry: "minecraft:block".to_owned(),
                tags: vec![RegistryTag {
                    identifier: "minecraft:mineable/pickaxe".to_owned(),
                    entries: vec![-1],
                }],
            }],
        };
        assert_eq!(invalid_tag.encode(), Err(PacketCodecError::InvalidField));
    }
}
