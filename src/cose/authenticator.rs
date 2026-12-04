use crate::cose::{CborDecoder, CborValue, CoseKey};
use crate::error::{MalformedCbor, Result};
use crate::signature::keys::PublicKey;

/// The authenticator-data flag bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per flag bit, as WebAuthn names them"
)]
pub struct AuthenticatorFlags {
    /// UP, bit 0.
    pub user_present: bool,
    /// UV, bit 2.
    pub user_verified: bool,
    /// BE, bit 3.
    pub backup_eligible: bool,
    /// BS, bit 4.
    pub backup_state: bool,
    /// AT, bit 6.
    pub attested_credential_data: bool,
    /// ED, bit 7.
    pub extension_data: bool,
}

impl AuthenticatorFlags {
    /// The flags of a flag byte.
    pub fn from_byte(byte: u8) -> Self {
        Self {
            user_present: byte & 0x01 != 0,
            user_verified: byte & 0x04 != 0,
            backup_eligible: byte & 0x08 != 0,
            backup_state: byte & 0x10 != 0,
            attested_credential_data: byte & 0x40 != 0,
            extension_data: byte & 0x80 != 0,
        }
    }
}

/// WebAuthn authenticator data (§6.1), decoded structurally: no ceremony policy.
#[derive(Debug, Clone, PartialEq)]
pub struct AuthenticatorData {
    /// The SHA-256 of the RP id.
    pub rp_id_hash: [u8; 32],
    /// The flags.
    pub flags: AuthenticatorFlags,
    /// The signature counter.
    pub sign_count: u32,
    /// The AAGUID, when attested credential data is present.
    pub aaguid: Option<[u8; 16]>,
    /// The credential id, when attested credential data is present.
    pub credential_id: Option<Vec<u8>>,
    /// The credential public key, when attested credential data is present.
    pub cose_key: Option<PublicKey>,
    /// The credential public key's COSE bytes.
    pub cose_key_bytes: Option<Vec<u8>>,
}

impl AuthenticatorData {
    /// Parses authenticator data.
    ///
    /// Fails on data under 37 bytes, malformed attested credential data, a COSE key
    /// [`CoseKey::from_cbor`] refuses, and anything but one extension map (with ED) or nothing
    /// after it.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (Some(rp_id_hash), Some(flags), Some(counter)) = (
            bytes.get(..32).and_then(|hash| <[u8; 32]>::try_from(hash).ok()),
            bytes.get(32),
            bytes.get(33..37).and_then(|counter| <[u8; 4]>::try_from(counter).ok()),
        ) else {
            return Err(MalformedCbor::AuthenticatorDataTooShort.into());
        };
        let flags = AuthenticatorFlags::from_byte(*flags);
        let sign_count = u32::from_be_bytes(counter);
        let mut data = Self {
            rp_id_hash,
            flags,
            sign_count,
            aaguid: None,
            credential_id: None,
            cose_key: None,
            cose_key_bytes: None,
        };
        let mut offset = 37;
        if flags.attested_credential_data {
            let (Some(aaguid), Some(length)) = (
                bytes
                    .get(offset..offset + 16)
                    .and_then(|aaguid| <[u8; 16]>::try_from(aaguid).ok()),
                bytes.get(offset + 16..offset + 18),
            ) else {
                return Err(MalformedCbor::AttestedDataMissing.into());
            };
            offset += 18;
            let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
            if length < 1 || offset + length > bytes.len() {
                return Err(MalformedCbor::CredentialIdLength.into());
            }
            let credential_id = bytes[offset..offset + length].to_vec();
            offset += length;
            let result = CborDecoder.decode_first(&bytes[offset..])?;
            if !matches!(result.value, CborValue::Map(_) | CborValue::Array(_)) {
                return Err(MalformedCbor::CoseKeyNotAMap.into());
            }
            let cose_key_bytes = bytes[offset..offset + result.bytes_consumed].to_vec();
            offset += result.bytes_consumed;
            assert_no_trailing_data(bytes, offset, flags.extension_data)?;
            data.aaguid = Some(aaguid);
            data.credential_id = Some(credential_id);
            data.cose_key = Some(CoseKey::from_cbor(&cose_key_bytes)?);
            data.cose_key_bytes = Some(cose_key_bytes);
            return Ok(data);
        }
        assert_no_trailing_data(bytes, offset, flags.extension_data)?;
        Ok(data)
    }
}

fn assert_no_trailing_data(bytes: &[u8], offset: usize, extension_data: bool) -> Result<()> {
    let remaining = bytes.len() - offset;
    if !extension_data {
        if remaining != 0 {
            return Err(MalformedCbor::UnexpectedTrailingBytes.into());
        }
        return Ok(());
    }
    if remaining < 1 {
        return Err(MalformedCbor::ExtensionsMissing.into());
    }
    let result = CborDecoder.decode_first(&bytes[offset..])?;
    if !matches!(result.value, CborValue::Map(_) | CborValue::Array(_)) || result.bytes_consumed != remaining {
        return Err(MalformedCbor::MalformedExtensions.into());
    }
    Ok(())
}
