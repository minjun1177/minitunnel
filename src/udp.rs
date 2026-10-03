//! Datagram transport over the tunnel.
//!
//! The tunnel connection is a reliable, ordered byte stream, so UDP datagrams
//! need explicit boundaries. One tunnel connection carries every flow for a
//! single public UDP port; a flow id distinguishes the remote peers, which lets
//! the client give each peer its own local socket (so stateful services see
//! distinct sources).

use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest UDP payload we will relay.
pub const MAX_DATAGRAM: usize = 65535;

/// Upper bound on concurrently tracked flows per UDP port. Reaching it evicts
/// the least recently used flow, so memory stays bounded under scanning traffic.
pub const MAX_FLOWS: usize = 512;

/// Frame layout: `[u32 len][u32 flow][payload]`, where `len` covers the flow id
/// plus the payload.
pub async fn write_dgram<W: AsyncWrite + Unpin>(w: &mut W, flow: u32, data: &[u8]) -> Result<()> {
    if data.len() > MAX_DATAGRAM {
        bail!("datagram too large: {} bytes", data.len());
    }
    let len = (4 + data.len()) as u32;
    let mut buf = Vec::with_capacity(8 + data.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&flow.to_be_bytes());
    buf.extend_from_slice(data);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Reads exactly one datagram frame.
pub async fn read_dgram<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u32, Vec<u8>)> {
    let mut hdr = [0u8; 8];
    r.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes(hdr[..4].try_into().unwrap()) as usize;
    if len < 4 || len > 4 + MAX_DATAGRAM {
        bail!("invalid datagram frame length: {len}");
    }
    let flow = u32::from_be_bytes(hdr[4..8].try_into().unwrap());
    let mut data = vec![0u8; len - 4];
    r.read_exact(&mut data).await?;
    Ok((flow, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Datagram boundaries must survive the stream, including payloads far
    /// larger than any single network MTU.
    #[tokio::test]
    async fn roundtrips_and_preserves_boundaries() {
        let sizes = [0usize, 1, 1400, 8000, 65535];
        let mut buf: Vec<u8> = Vec::new();
        for (i, &n) in sizes.iter().enumerate() {
            let payload = vec![(i as u8).wrapping_add(7); n];
            write_dgram(&mut buf, i as u32 + 1, &payload).await.unwrap();
        }

        let mut cursor = std::io::Cursor::new(buf);
        for (i, &n) in sizes.iter().enumerate() {
            let (flow, data) = read_dgram(&mut cursor).await.unwrap();
            assert_eq!(flow, i as u32 + 1, "flow id for datagram {i}");
            assert_eq!(data.len(), n, "length of datagram {i}");
            assert!(data.iter().all(|&b| b == (i as u8).wrapping_add(7)));
        }
    }

    #[tokio::test]
    async fn rejects_oversized_payload() {
        let mut buf: Vec<u8> = Vec::new();
        let too_big = vec![0u8; MAX_DATAGRAM + 1];
        assert!(write_dgram(&mut buf, 1, &too_big).await.is_err());
    }

    #[tokio::test]
    async fn rejects_bogus_frame_length() {
        // len field claims more than a datagram can hold.
        let mut frame = Vec::new();
        frame.extend_from_slice(&u32::MAX.to_be_bytes());
        frame.extend_from_slice(&1u32.to_be_bytes());
        let mut cursor = std::io::Cursor::new(frame);
        assert!(read_dgram(&mut cursor).await.is_err());
    }
}
