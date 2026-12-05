//! RFC 9987 framing for the per-invocation seed agent.
//!
//! This module deliberately knows nothing about keys or Windows handles. It
//! accepts one complete request payload (without the uint32 frame length) and
//! returns either a bounded response payload or a close decision. The signer
//! returns the complete SSH signature blob (`string type || string body`).

use std::io;

pub(crate) const MAX_FRAME: usize = 256 * 1024;
pub(crate) const SSH_AGENT_FAILURE: u8 = 5;
pub(crate) const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub(crate) const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub(crate) const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
pub(crate) const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FrameDecision {
    Reply,
    Close,
}

pub(crate) trait FrameSigner {
    fn public_blob(&self) -> &[u8];
    fn sign(&self, data: &[u8], flags: u32) -> io::Result<Vec<u8>>;
}

fn failure() -> Vec<u8> {
    vec![SSH_AGENT_FAILURE]
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) -> io::Result<()> {
    let len = u32::try_from(value.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "SSH string too large"))?;
    let new_len = out
        .len()
        .checked_add(4 + value.len())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "SSH frame overflow"))?;
    if new_len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SSH frame too large",
        ));
    }
    put_u32(out, len);
    out.extend_from_slice(value);
    Ok(())
}

fn take_u32<'a>(input: &'a [u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let bytes = input.get(*pos..end)?;
    *pos = end;
    Some(u32::from_be_bytes(bytes.try_into().ok()?))
}

fn take_string<'a>(input: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = take_u32(input, pos)? as usize;
    let end = pos.checked_add(len)?;
    let value = input.get(*pos..end)?;
    *pos = end;
    Some(value)
}

fn identities(signer: &impl FrameSigner) -> io::Result<Vec<u8>> {
    let blob = signer.public_blob();
    if blob.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty public blob",
        ));
    }
    let mut out = Vec::with_capacity(1 + 4 + 4 + blob.len() + 4);
    out.push(SSH2_AGENT_IDENTITIES_ANSWER);
    put_u32(&mut out, 1);
    put_string(&mut out, blob)?;
    // The seed agent never exposes the vault record name or a user comment.
    put_string(&mut out, b"")?;
    Ok(out)
}

fn valid_signature_blob(blob: &[u8]) -> bool {
    let mut pos = 0;
    let Some(kind) = take_string(blob, &mut pos) else {
        return false;
    };
    if kind.is_empty() {
        return false;
    }
    let Some(body) = take_string(blob, &mut pos) else {
        return false;
    };
    !body.is_empty() && pos == blob.len()
}

fn sign(signer: &impl FrameSigner, payload: &[u8]) -> io::Result<Vec<u8>> {
    let mut pos = 1;
    let Some(key) = take_string(payload, &mut pos) else {
        return Ok(failure());
    };
    let Some(data) = take_string(payload, &mut pos) else {
        return Ok(failure());
    };
    let Some(flags) = take_u32(payload, &mut pos) else {
        return Ok(failure());
    };
    if pos != payload.len() {
        return Ok(failure());
    }
    // RFC 8332 permits exactly RSA-SHA2-256 (2) or RSA-SHA2-512 (4); zero
    // is the ordinary ECDSA/ML-DSA/Ed25519 flag set. Combined/unknown flags
    // are refused before the signer is called; there is no SHA-1 downgrade.
    if !matches!(flags, 0 | 2 | 4) {
        return Ok(failure());
    }
    if key != signer.public_blob() {
        return Ok(failure());
    }
    let signature = match signer.sign(data, flags) {
        Ok(value) => value,
        Err(_) => return Ok(failure()),
    };
    if !valid_signature_blob(&signature) {
        return Ok(failure());
    }
    let mut out = Vec::with_capacity(1 + 4 + signature.len());
    out.push(SSH2_AGENT_SIGN_RESPONSE);
    put_string(&mut out, &signature)?;
    Ok(out)
}

/// Handles one complete, already length-checked request. Malformed request
/// structure closes the connection without invoking the signer. Valid but
/// unsupported operations/keys/flags receive SSH_AGENT_FAILURE.
pub(crate) fn handle_frame(
    signer: &impl FrameSigner,
    payload: &[u8],
) -> io::Result<(FrameDecision, Vec<u8>)> {
    if payload.is_empty() || payload.len() > MAX_FRAME {
        return Ok((FrameDecision::Close, Vec::new()));
    }
    match payload[0] {
        SSH2_AGENTC_REQUEST_IDENTITIES => {
            if payload.len() != 1 {
                return Ok((FrameDecision::Close, Vec::new()));
            }
            Ok((FrameDecision::Reply, identities(signer)?))
        }
        SSH2_AGENTC_SIGN_REQUEST => {
            // Distinguish malformed structure from a valid refusal. Parsing
            // here ensures truncated strings never reach the signer.
            let mut pos = 1;
            let valid = take_string(payload, &mut pos).is_some()
                && take_string(payload, &mut pos).is_some()
                && take_u32(payload, &mut pos).is_some()
                && pos == payload.len();
            if !valid {
                return Ok((FrameDecision::Close, Vec::new()));
            }
            Ok((FrameDecision::Reply, sign(signer, payload)?))
        }
        // Add/remove/lock/unlock/extensions and every unknown operation are
        // deliberately unsupported by this single-identity agent.
        _ => Ok((FrameDecision::Reply, failure())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSigner {
        blob: Vec<u8>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl FrameSigner for TestSigner {
        fn public_blob(&self) -> &[u8] {
            &self.blob
        }
        fn sign(&self, data: &[u8], flags: u32) -> io::Result<Vec<u8>> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let mut out = Vec::new();
            put_string(&mut out, b"test-signature")?;
            let mut body = Vec::from(data);
            body.push(flags as u8);
            put_string(&mut out, &body)?;
            Ok(out)
        }
    }

    fn signer() -> TestSigner {
        TestSigner {
            blob: b"public-blob".to_vec(),
            calls: 0.into(),
        }
    }

    fn string(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&(value.len() as u32).to_be_bytes());
        out.extend_from_slice(value);
    }

    #[test]
    fn list_has_one_blob_and_empty_comment() {
        let (decision, response) = handle_frame(&signer(), &[11]).unwrap();
        assert_eq!(decision, FrameDecision::Reply);
        let mut pos = 1;
        assert_eq!(response[0], 12);
        assert_eq!(take_u32(&response, &mut pos), Some(1));
        assert_eq!(take_string(&response, &mut pos), Some(&b"public-blob"[..]));
        assert_eq!(take_string(&response, &mut pos), Some(&b""[..]));
        assert_eq!(pos, response.len());
    }

    #[test]
    fn fragmented_fields_and_trailing_bytes_close_without_signing() {
        let signer = signer();
        for request in [vec![13], vec![13, 0, 0, 0], {
            let mut r = vec![13];
            string(&mut r, b"public-blob");
            string(&mut r, b"data");
            r.extend_from_slice(&0u32.to_be_bytes());
            r.push(0);
            r
        }] {
            let (decision, _) = handle_frame(&signer, &request).unwrap();
            assert_eq!(decision, FrameDecision::Close);
        }
        assert_eq!(signer.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn bad_key_flags_and_operations_fail_without_signing() {
        let signer = signer();
        let mut request = vec![13];
        string(&mut request, b"other");
        string(&mut request, b"data");
        request.extend_from_slice(&0u32.to_be_bytes());
        assert_eq!(handle_frame(&signer, &request).unwrap().1, failure());
        for flags in [1u32, 3, 5, 0x8000_0000] {
            let mut request = vec![13];
            string(&mut request, b"public-blob");
            string(&mut request, b"data");
            request.extend_from_slice(&flags.to_be_bytes());
            assert_eq!(handle_frame(&signer, &request).unwrap().1, failure());
        }
        assert_eq!(handle_frame(&signer, &[17]).unwrap().1, failure());
        assert_eq!(signer.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn valid_sign_response_is_one_tagged_blob() {
        let signer = signer();
        let mut request = vec![13];
        string(&mut request, b"public-blob");
        string(&mut request, b"challenge");
        request.extend_from_slice(&2u32.to_be_bytes());
        let (decision, response) = handle_frame(&signer, &request).unwrap();
        assert_eq!(decision, FrameDecision::Reply);
        assert_eq!(response[0], 14);
        let mut pos = 1;
        let blob = take_string(&response, &mut pos).unwrap();
        assert!(valid_signature_blob(blob));
        assert_eq!(pos, response.len());
        assert_eq!(signer.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}
