use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::SError;

#[cfg(test)]
mod decode_bounds_test;
#[cfg(test)]
mod socks5_addr_test;

pub mod socks5;
pub mod squic;
/// SEncode is a asyc trait for encoding. It can be automatically derived for struct by the SEncode macro
/// as long as fields are SEncode.
/// For enum, the macro will encode discriminant as u8/u16... defined by `#[repr(*)]` before encoding the content. So the enum can be decoded by first reading a u8/u16...  
/// and then decoding the content based on the value of disriminant.
/// For enum, at most one field is supported.
/// named field is not supported for enum for SDecode macro.
/// `#[repr(*)]` is required for enum to specify the type of discriminant.
#[async_trait::async_trait]
pub trait SEncode {
    async fn encode<T: AsyncWrite + Unpin + Send>(&self, s: &mut T) -> Result<(), SError>;
}

/// Shared per-message byte budget threaded through nested [`SDecode`] calls
/// so arbitrarily nested collections (e.g. `Vec<String>` in `ListUsers`)
/// cannot accumulate unbounded memory before decoding fails.
#[derive(Debug)]
pub struct DecodeBudget {
    remaining: usize,
}

impl DecodeBudget {
    pub const fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    pub const fn remaining(&self) -> usize {
        self.remaining
    }

    /// Charge `bytes` against this message's remaining budget before growing an
    /// allocation. Returns [`SError::ProtocolViolation`] when exhausted.
    pub fn take(&mut self, bytes: usize) -> Result<(), SError> {
        if bytes > self.remaining {
            return Err(SError::ProtocolViolation);
        }
        self.remaining -= bytes;
        Ok(())
    }
}

impl Default for DecodeBudget {
    fn default() -> Self {
        Self::new(MAX_DECODE_MESSAGE_BYTES)
    }
}

/// A async decoding trait. It can be automatically derived for struct by the SDecode macro as long as fields are SDecode.
/// For enum, the macro will first read a u8/u16... defined by `#[repr(*)]` as discriminant and then decode the content based on the value of disriminant.
/// At most one field is supported for enum. Named field is not supported for enum for SDecode macro.
/// `#[repr(*)]` is required for enum to specify the type of discriminant.
#[async_trait::async_trait]
pub trait SDecode
where
    Self: Sized + Send,
{
    async fn decode<T: AsyncRead + Unpin + Send>(s: &mut T) -> Result<Self, SError> {
        let mut budget = DecodeBudget::default();
        Self::decode_with_budget(s, &mut budget).await
    }

    async fn decode_with_budget<T: AsyncRead + Unpin + Send>(
        s: &mut T,
        budget: &mut DecodeBudget,
    ) -> Result<Self, SError>;
}

#[async_trait::async_trait]
impl<S: SEncode + Send + Sync> SEncode for Arc<S> {
    async fn encode<T: AsyncWrite + Unpin + Send>(&self, s: &mut T) -> Result<(), SError> {
        self.as_ref().encode(s).await?;
        Ok(())
    }
}
#[async_trait::async_trait]
impl<S: SDecode + Sync> SDecode for Arc<S> {
    async fn decode_with_budget<T: AsyncRead + Unpin + Send>(
        s: &mut T,
        budget: &mut DecodeBudget,
    ) -> Result<Self, SError> {
        let data = S::decode_with_budget(s, budget).await?;
        Ok(Arc::new(data))
    }
}
#[async_trait::async_trait]
impl<const N: usize> SEncode for [u8; N] {
    async fn encode<T: AsyncWrite + Unpin + Send>(&self, s: &mut T) -> Result<(), SError> {
        s.write_all(self).await?;
        Ok(())
    }
}
#[async_trait::async_trait]
impl<const N: usize> SDecode for [u8; N] {
    async fn decode_with_budget<T: AsyncRead + Unpin + Send>(
        s: &mut T,
        _budget: &mut DecodeBudget,
    ) -> Result<Self, SError> {
        let mut data = [0u8; N];
        s.read_exact(&mut data).await?;
        Ok(data)
    }
}

#[async_trait::async_trait]
impl<T: SEncode + Send + Sync, E: SEncode + Send + Sync> SEncode for Result<T, E> {
    async fn encode<W: AsyncWrite + Unpin + Send>(&self, s: &mut W) -> Result<(), SError> {
        match self {
            Ok(val) => {
                0u8.encode(s).await?;
                val.encode(s).await?;
            }
            Err(val) => {
                1u8.encode(s).await?;
                val.encode(s).await?;
            }
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl<T: SDecode, E: SDecode> SDecode for Result<T, E> {
    async fn decode_with_budget<R: AsyncRead + Unpin + Send>(
        s: &mut R,
        budget: &mut DecodeBudget,
    ) -> Result<Self, SError> {
        let tag = u8::decode_with_budget(s, budget).await?;
        match tag {
            0 => {
                let val = T::decode_with_budget(s, budget).await?;
                Ok(Ok(val))
            }
            1 => {
                let val = E::decode_with_budget(s, budget).await?;
                Ok(Err(val))
            }
            _ => Err(SError::ProtocolViolation),
        }
    }
}

#[async_trait::async_trait]
impl SEncode for () {
    async fn encode<T: AsyncWrite + Unpin + Send>(&self, _s: &mut T) -> Result<(), SError> {
        Ok(())
    }
}

#[async_trait::async_trait]
impl SDecode for () {
    async fn decode_with_budget<T: AsyncRead + Unpin + Send>(
        _s: &mut T,
        _budget: &mut DecodeBudget,
    ) -> Result<Self, SError> {
        Ok(())
    }
}

#[async_trait::async_trait]
impl<E: SEncode + Send + Sync> SEncode for Vec<E> {
    async fn encode<T: AsyncWrite + Unpin + Send>(&self, s: &mut T) -> Result<(), SError> {
        let len = self.len() as u32;
        len.encode(s).await?;
        for item in self {
            item.encode(s).await?;
        }
        Ok(())
    }
}
/// Hard upper bounds on decoded `Vec<E>` payloads (`String` included) and on
/// the total bytes accumulated across all nested collections in one message.
/// - Single `Vec<u8>` / `String`: capped at 64 KiB (`MAX_DECODE_VEC_ELEMS`).
/// - Shared per-message nested budget: capped at 1 MiB (`MAX_DECODE_MESSAGE_BYTES`)
///   so iOS Network Extensions cannot be OOM'd by nested `Vec<String>` replies.
pub const MAX_DECODE_VEC_ELEMS: usize = 64 * 1024;
pub const MAX_DECODE_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_DECODE_VEC_BYTES: usize = MAX_DECODE_MESSAGE_BYTES;

#[async_trait::async_trait]
impl<E: SDecode + Send + Sync> SDecode for Vec<E> {
    async fn decode_with_budget<T: AsyncRead + Unpin + Send>(
        s: &mut T,
        budget: &mut DecodeBudget,
    ) -> Result<Self, SError> {
        let len = u32::decode_with_budget(s, budget).await? as usize;
        let elem_size = std::mem::size_of::<E>().max(1);
        let max_elems = MAX_DECODE_VEC_ELEMS.min(MAX_DECODE_VEC_BYTES / elem_size);
        if len > max_elems {
            return Err(SError::ProtocolViolation);
        }
        let total_shallow = len
            .checked_mul(elem_size)
            .ok_or(SError::ProtocolViolation)?;
        if total_shallow > budget.remaining() {
            return Err(SError::ProtocolViolation);
        }
        let mut data = Vec::new();
        for _ in 0..len {
            budget.take(elem_size)?;
            data.push(E::decode_with_budget(s, budget).await?);
        }
        Ok(data)
    }
}
#[async_trait::async_trait]
impl SEncode for String {
    async fn encode<T: AsyncWrite + Unpin + Send>(&self, s: &mut T) -> Result<(), SError> {
        self.as_bytes().to_vec().encode(s).await
    }
}
#[async_trait::async_trait]
impl SDecode for String {
    async fn decode_with_budget<T: AsyncRead + Unpin + Send>(
        s: &mut T,
        budget: &mut DecodeBudget,
    ) -> Result<Self, SError> {
        let len = u32::decode_with_budget(s, budget).await? as usize;
        if len > MAX_DECODE_VEC_ELEMS || len > budget.remaining() {
            return Err(SError::ProtocolViolation);
        }
        let mut data = Vec::new();
        let mut scratch = [0u8; 4096];
        while data.len() < len {
            let to_read = (len - data.len()).min(scratch.len());
            s.read_exact(&mut scratch[..to_read]).await?;
            budget.take(to_read)?;
            data.extend_from_slice(&scratch[..to_read]);
        }
        Ok(String::from_utf8(data).map_err(|_| SError::ProtocolViolation)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn vec_and_string_decode_reject_oversized_length_prefixes() {
        for bad_len in [(MAX_DECODE_VEC_ELEMS + 1) as u32, u32::MAX] {
            let wire = bad_len.to_be_bytes();
            let err = Vec::<u8>::decode(&mut Cursor::new(&wire))
                .await
                .unwrap_err();
            assert!(matches!(err, SError::ProtocolViolation));

            let err = String::decode(&mut Cursor::new(&wire)).await.unwrap_err();
            assert!(matches!(err, SError::ProtocolViolation));
        }

        // Larger element types scale max element count down by `MAX_DECODE_VEC_BYTES / size_of::<E>()`.
        let too_many_large = ((MAX_DECODE_VEC_BYTES / 65536) + 1) as u32;
        let err = Vec::<[u8; 65536]>::decode(&mut Cursor::new(&too_many_large.to_be_bytes()))
            .await
            .unwrap_err();
        assert!(matches!(err, SError::ProtocolViolation));

        // Valid payload up to the cap decodes cleanly.
        let mut encoded = Vec::new();
        let original = "hello-shadowquic".to_owned();
        original.encode(&mut encoded).await.unwrap();
        let decoded = String::decode(&mut Cursor::new(&encoded)).await.unwrap();
        assert_eq!(decoded, original);

        // Nested Vec<String> (e.g. ListUsers) shares one per-message byte budget so
        // many <=64 KiB strings cannot accumulate past MAX_DECODE_MESSAGE_BYTES.
        let many_big_strings: Vec<String> = (0..32).map(|_| "x".repeat(48 * 1024)).collect();
        let mut nested_wire = Vec::new();
        many_big_strings.encode(&mut nested_wire).await.unwrap();
        let err = Vec::<String>::decode(&mut Cursor::new(&nested_wire))
            .await
            .unwrap_err();
        assert!(matches!(err, SError::ProtocolViolation));

        // Explicit small budget rejects nested allocations as soon as cumulative bytes exceed limit.
        let small_list = vec!["a".repeat(60), "b".repeat(60)];
        let mut small_wire = Vec::new();
        small_list.encode(&mut small_wire).await.unwrap();
        let mut budget = DecodeBudget::new(100);
        let err = Vec::<String>::decode_with_budget(&mut Cursor::new(&small_wire), &mut budget)
            .await
            .unwrap_err();
        assert!(matches!(err, SError::ProtocolViolation));
    }
}
