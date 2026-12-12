use crate::MAX_FRAME_BYTES;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvokeBody {
    pub generation: u64,
    pub now_unix: u64,
    pub expires_at_unix: u64,
    pub policy_revision: u64,
    pub nonce: [u8; 16],
    pub tenant: String,
    pub caller: String,
    pub service: String,
    pub operation: String,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Frame {
    Hello {
        peer: String,
        hybrid_required: bool,
    },
    HelloOk,
    HelloReject {
        code: u16,
    },
    Heartbeat {
        generation: u64,
        now_unix: u64,
    },
    Invoke(InvokeBody),
    Result {
        code: u16,
        payload: Vec<u8>,
    },
    OpenStream {
        id: u32,
    },
    StreamData {
        id: u32,
        fin: bool,
        payload: Vec<u8>,
    },
    StreamCredit {
        id: u32,
        credit: u32,
    },
    StreamReset {
        id: u32,
        code: u16,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CodecError {
    Truncated,
    TooLarge,
    UnknownTag,
    BadString,
}

pub fn encode(frame: &Frame) -> Result<Vec<u8>, CodecError> {
    let mut body = Vec::new();
    match frame {
        Frame::Hello {
            peer,
            hybrid_required,
        } => {
            body.push(1);
            body.push(u8::from(*hybrid_required));
            put_str(&mut body, peer)?;
        }
        Frame::HelloOk => body.push(2),
        Frame::HelloReject { code } => {
            body.push(3);
            body.extend_from_slice(&code.to_be_bytes());
        }
        Frame::Heartbeat {
            generation,
            now_unix,
        } => {
            body.push(4);
            body.extend_from_slice(&generation.to_be_bytes());
            body.extend_from_slice(&now_unix.to_be_bytes());
        }
        Frame::Invoke(invoke) => {
            body.push(5);
            body.extend_from_slice(&invoke.generation.to_be_bytes());
            body.extend_from_slice(&invoke.now_unix.to_be_bytes());
            body.extend_from_slice(&invoke.expires_at_unix.to_be_bytes());
            body.extend_from_slice(&invoke.policy_revision.to_be_bytes());
            body.extend_from_slice(&invoke.nonce);
            put_str(&mut body, &invoke.tenant)?;
            put_str(&mut body, &invoke.caller)?;
            put_str(&mut body, &invoke.service)?;
            put_str(&mut body, &invoke.operation)?;
            put_bytes(&mut body, &invoke.payload)?;
        }
        Frame::Result { code, payload } => {
            body.push(6);
            body.extend_from_slice(&code.to_be_bytes());
            put_bytes(&mut body, payload)?;
        }
        Frame::OpenStream { id } => {
            body.push(7);
            body.extend_from_slice(&id.to_be_bytes());
        }
        Frame::StreamData { id, fin, payload } => {
            body.push(8);
            body.extend_from_slice(&id.to_be_bytes());
            body.push(u8::from(*fin));
            put_bytes(&mut body, payload)?;
        }
        Frame::StreamCredit { id, credit } => {
            body.push(9);
            body.extend_from_slice(&id.to_be_bytes());
            body.extend_from_slice(&credit.to_be_bytes());
        }
        Frame::StreamReset { id, code } => {
            body.push(10);
            body.extend_from_slice(&id.to_be_bytes());
            body.extend_from_slice(&code.to_be_bytes());
        }
    }
    if body.len() > MAX_FRAME_BYTES {
        return Err(CodecError::TooLarge);
    }
    let mut out = Vec::with_capacity(4 + body.len());
    let len = u32::try_from(body.len()).map_err(|_| CodecError::TooLarge)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode(mut input: &[u8]) -> Result<Frame, CodecError> {
    let len = read_u32(&mut input)?;
    if len as usize != input.len() || input.is_empty() || input.len() > MAX_FRAME_BYTES {
        return Err(CodecError::Truncated);
    }
    let tag = input[0];
    input = &input[1..];
    match tag {
        1 => {
            let hybrid_required = read_bool(&mut input)?;
            let peer = take_str(&mut input)?.to_owned();
            finish(input)?;
            Ok(Frame::Hello {
                peer,
                hybrid_required,
            })
        }
        2 => {
            finish(input)?;
            Ok(Frame::HelloOk)
        }
        3 => {
            let code = read_u16(&mut input)?;
            finish(input)?;
            Ok(Frame::HelloReject { code })
        }
        4 => {
            let generation = read_u64(&mut input)?;
            let now_unix = read_u64(&mut input)?;
            finish(input)?;
            Ok(Frame::Heartbeat {
                generation,
                now_unix,
            })
        }
        5 => {
            let generation = read_u64(&mut input)?;
            let now_unix = read_u64(&mut input)?;
            let expires_at_unix = read_u64(&mut input)?;
            let policy_revision = read_u64(&mut input)?;
            let mut nonce = [0u8; 16];
            if input.len() < 16 {
                return Err(CodecError::Truncated);
            }
            nonce.copy_from_slice(&input[..16]);
            input = &input[16..];
            let tenant = take_str(&mut input)?.to_owned();
            let caller = take_str(&mut input)?.to_owned();
            let service = take_str(&mut input)?.to_owned();
            let operation = take_str(&mut input)?.to_owned();
            let payload = take_bytes(&mut input)?.to_vec();
            finish(input)?;
            Ok(Frame::Invoke(InvokeBody {
                generation,
                now_unix,
                expires_at_unix,
                policy_revision,
                nonce,
                tenant,
                caller,
                service,
                operation,
                payload,
            }))
        }
        6 => {
            let code = read_u16(&mut input)?;
            let payload = take_bytes(&mut input)?.to_vec();
            finish(input)?;
            Ok(Frame::Result { code, payload })
        }
        7 => {
            let id = read_u32(&mut input)?;
            finish(input)?;
            Ok(Frame::OpenStream { id })
        }
        8 => {
            let id = read_u32(&mut input)?;
            let fin = read_bool(&mut input)?;
            let payload = take_bytes(&mut input)?.to_vec();
            finish(input)?;
            Ok(Frame::StreamData { id, fin, payload })
        }
        9 => {
            let id = read_u32(&mut input)?;
            let credit = read_u32(&mut input)?;
            finish(input)?;
            Ok(Frame::StreamCredit { id, credit })
        }
        10 => {
            let id = read_u32(&mut input)?;
            let code = read_u16(&mut input)?;
            finish(input)?;
            Ok(Frame::StreamReset { id, code })
        }
        _ => Err(CodecError::UnknownTag),
    }
}

fn finish(input: &[u8]) -> Result<(), CodecError> {
    if input.is_empty() {
        Ok(())
    } else {
        Err(CodecError::Truncated)
    }
}

fn put_str(out: &mut Vec<u8>, value: &str) -> Result<(), CodecError> {
    put_bytes(out, value.as_bytes())
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), CodecError> {
    let len = u16::try_from(value.len()).map_err(|_| CodecError::TooLarge)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value);
    Ok(())
}

fn read_u8(input: &mut &[u8]) -> Result<u8, CodecError> {
    let byte = *input.first().ok_or(CodecError::Truncated)?;
    *input = &input[1..];
    Ok(byte)
}

fn read_bool(input: &mut &[u8]) -> Result<bool, CodecError> {
    match read_u8(input)? {
        0 => Ok(false),
        1 => Ok(true),
        // Reject ambiguous encodings rather than treating invalid flags as false.
        _ => Err(CodecError::UnknownTag),
    }
}

fn read_u16(input: &mut &[u8]) -> Result<u16, CodecError> {
    if input.len() < 2 {
        return Err(CodecError::Truncated);
    }
    let value = u16::from_be_bytes([input[0], input[1]]);
    *input = &input[2..];
    Ok(value)
}

fn read_u32(input: &mut &[u8]) -> Result<u32, CodecError> {
    if input.len() < 4 {
        return Err(CodecError::Truncated);
    }
    let value = u32::from_be_bytes([input[0], input[1], input[2], input[3]]);
    *input = &input[4..];
    Ok(value)
}

fn read_u64(input: &mut &[u8]) -> Result<u64, CodecError> {
    if input.len() < 8 {
        return Err(CodecError::Truncated);
    }
    let mut buf = [0u8; 8];
    buf.copy_from_slice(&input[..8]);
    *input = &input[8..];
    Ok(u64::from_be_bytes(buf))
}

fn take_str<'a>(input: &mut &'a [u8]) -> Result<&'a str, CodecError> {
    let bytes = take_bytes(input)?;
    std::str::from_utf8(bytes).map_err(|_| CodecError::BadString)
}

fn take_bytes<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], CodecError> {
    let len = usize::from(read_u16(input)?);
    if input.len() < len {
        return Err(CodecError::Truncated);
    }
    let (head, tail) = input.split_at(len);
    *input = tail;
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_boolean_flags_are_rejected() {
        let mut hello = encode(&Frame::Hello {
            peer: "peer".into(),
            hybrid_required: true,
        })
        .unwrap();
        hello[5] = 2;
        assert_eq!(decode(&hello), Err(CodecError::UnknownTag));
        let mut stream = encode(&Frame::StreamData {
            id: 1,
            fin: true,
            payload: vec![1],
        })
        .unwrap();
        stream[9] = 255;
        assert_eq!(decode(&stream), Err(CodecError::UnknownTag));
    }

    #[test]
    fn invoke_frame_roundtrips() {
        let frame = Frame::Invoke(InvokeBody {
            generation: 2,
            now_unix: 10,
            expires_at_unix: 20,
            policy_revision: 1,
            nonce: [9; 16],
            tenant: "tenant-a".into(),
            caller: "caller-1".into(),
            service: "echo-svc".into(),
            operation: "echo".into(),
            payload: b"ping".to_vec(),
        });
        let bytes = encode(&frame).unwrap();
        assert_eq!(decode(&bytes).unwrap(), frame);
    }
}
