//! Minimal RFC 6455 WebSocket (WSS) adapter over an established TLS stream
//! (ADR-018 §6.2 `TransportProtocol::Wss`).
//!
//! [`WsStream`] performs the HTTP/1.1 `101 Switching Protocols` handshake and
//! then exposes **binary WebSocket messages as a standard `AsyncRead +
//! AsyncWrite` byte stream**. That lets the exact same `PathAuth` + datagram
//! framing + UDP pump / authenticated ingress state machine run unchanged over
//! TLS-443 or WSS:
//!
//! - client → server frames are always masked with a fresh OS-RNG 32-bit mask;
//! - server → client frames are unmasked, and masked server frames are rejected;
//! - ping → pong, close handshake, fragmented binary messages, partial TCP
//!   reads/writes, and pipelined first frames after `101` are all handled;
//! - text frames, reserved opcodes, 64-bit lengths (> 65535) and oversized HTTP
//!   headers (> 8 KiB) fail closed.

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use sha1::{Digest, Sha1};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::error::TransportError;
use crate::frame::MAX_FRAME_PAYLOAD;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
/// Default WSS upgrade path used by `meshlet-relay-agent` when `[transport]
/// ws_path` is not overridden.
pub const DEFAULT_WS_PATH: &str = "/meshlet-transport";
const MAX_HTTP_HEAD_BYTES: usize = 8192;

fn invalid(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

fn unexpected_eof(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::UnexpectedEof, msg.to_string())
}

/// RFC 6455 §1.3 `Sec-WebSocket-Accept` value for a client key.
pub fn websocket_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    data_encoding::BASE64.encode(&hasher.finalize())
}

fn generate_client_key() -> Result<String, TransportError> {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|e| TransportError::Auth(format!("OS RNG: {e}")))?;
    Ok(data_encoding::BASE64.encode(&nonce))
}

fn validate_ws_path(path: &str) -> Result<(), TransportError> {
    if !path.starts_with('/')
        || path.len() > 256
        || path.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err(TransportError::Frame(format!(
            "invalid WebSocket path {path:?}"
        )));
    }
    Ok(())
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(String, Vec<u8>), TransportError> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(buf[..pos + 4].to_vec())
                .map_err(|_| invalid("WebSocket HTTP head is not UTF-8"))?;
            return Ok((head, buf[pos + 4..].to_vec()));
        }
        if buf.len() > MAX_HTTP_HEAD_BYTES {
            return Err(invalid("WebSocket HTTP head exceeds 8192 bytes").into());
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(unexpected_eof("EOF during WebSocket HTTP upgrade").into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

fn has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

/// Perform the client HTTP Upgrade and return a masked-outgoing [`WsStream`].
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    host_header: &str,
    path: &str,
) -> Result<WsStream<S>, TransportError> {
    validate_ws_path(path)?;
    if host_header.is_empty() || host_header.chars().any(|c| c.is_control() || c == ' ') {
        return Err(invalid("invalid WebSocket Host header").into());
    }
    let key = generate_client_key()?;
    let expected = websocket_accept(&key);
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head, leftover) = read_http_head(&mut stream).await?;
    let status = head.lines().next().unwrap_or("");
    let mut parts = status.split_whitespace();
    let http_ok = matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0"));
    let code_ok = parts.next() == Some("101");
    let upgrade_ok = header_value(&head, "upgrade").is_some_and(|v| has_token(v, "websocket"));
    let conn_ok = header_value(&head, "connection").is_some_and(|v| has_token(v, "upgrade"));
    let accept_ok = header_value(&head, "sec-websocket-accept") == Some(expected.as_str());
    if !(http_ok && code_ok && upgrade_ok && conn_ok && accept_ok) {
        return Err(invalid(format!("WebSocket upgrade rejected: {status}")).into());
    }
    Ok(WsStream::new(stream, true, leftover))
}

/// Perform the server HTTP Upgrade and return an unmasked-outgoing [`WsStream`].
pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    expected_path: &str,
) -> Result<WsStream<S>, TransportError> {
    validate_ws_path(expected_path)?;
    let (head, leftover) = read_http_head(&mut stream).await?;
    let request_line = head.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method_ok = parts.next() == Some("GET");
    let path_ok = parts.next() == Some(expected_path);
    let http_ok = parts.next() == Some("HTTP/1.1");
    let upgrade_ok = header_value(&head, "upgrade").is_some_and(|v| has_token(v, "websocket"));
    let conn_ok = header_value(&head, "connection").is_some_and(|v| has_token(v, "upgrade"));
    let version_ok = header_value(&head, "sec-websocket-version") == Some("13");
    let key = header_value(&head, "sec-websocket-key").unwrap_or("");
    let key_ok = data_encoding::BASE64
        .decode(key.as_bytes())
        .map(|b| b.len() == 16)
        .unwrap_or(false);
    if !(method_ok && path_ok && http_ok && upgrade_ok && conn_ok && version_ok && key_ok) {
        return Err(invalid(format!("invalid WebSocket upgrade request: {request_line}")).into());
    }
    let accept = websocket_accept(key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(WsStream::new(stream, false, leftover))
}

enum Decoded {
    Incomplete,
    Frame {
        fin: bool,
        opcode: u8,
        payload: Vec<u8>,
    },
}

/// An established WebSocket connection presented as a binary message stream.
pub struct WsStream<S> {
    inner: S,
    mask_outgoing: bool,
    raw_in: Vec<u8>,
    msg_in: Vec<u8>,
    msg_pos: usize,
    fragment_in: Vec<u8>,
    in_fragment: bool,
    out_buf: Vec<u8>,
    out_pos: usize,
    out_accepted_len: usize,
    control_out: VecDeque<Vec<u8>>,
    close_sent: bool,
    read_eof: bool,
}

impl<S> WsStream<S> {
    fn new(inner: S, mask_outgoing: bool, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            mask_outgoing,
            raw_in: leftover,
            msg_in: Vec::new(),
            msg_pos: 0,
            fragment_in: Vec::new(),
            in_fragment: false,
            out_buf: Vec::new(),
            out_pos: 0,
            out_accepted_len: 0,
            control_out: VecDeque::new(),
            close_sent: false,
            read_eof: false,
        }
    }

    fn encode_frame(&self, opcode: u8, payload: &[u8]) -> Result<Vec<u8>, TransportError> {
        if payload.len() > MAX_FRAME_PAYLOAD {
            return Err(invalid("WebSocket message exceeds 65535 bytes").into());
        }
        let mask_bit = if self.mask_outgoing { 0x80 } else { 0x00 };
        let mut out = Vec::with_capacity(payload.len() + 14);
        out.push(0x80 | opcode);
        if payload.len() < 126 {
            out.push(mask_bit | payload.len() as u8);
        } else {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        if self.mask_outgoing {
            let mut mask = [0u8; 4];
            getrandom::fill(&mut mask).map_err(|e| TransportError::Auth(format!("OS RNG: {e}")))?;
            out.extend_from_slice(&mask);
            out.extend(payload.iter().zip(mask.iter().cycle()).map(|(b, m)| b ^ m));
        } else {
            out.extend_from_slice(payload);
        }
        Ok(out)
    }

    fn next_frame(&mut self) -> Result<Decoded, io::Error> {
        if self.raw_in.len() < 2 {
            return Ok(Decoded::Incomplete);
        }
        let b0 = self.raw_in[0];
        let b1 = self.raw_in[1];
        if b0 & 0x70 != 0 {
            return Err(invalid(
                "WebSocket RSV bits set without negotiated extension",
            ));
        }
        let fin = b0 & 0x80 != 0;
        let opcode = b0 & 0x0f;
        let masked = b1 & 0x80 != 0;
        // RFC 6455 §5.1: client frames MUST be masked, server frames MUST NOT.
        if masked == self.mask_outgoing {
            return Err(invalid("WebSocket frame mask direction violation"));
        }
        let mut len = usize::from(b1 & 0x7f);
        let mut offset = 2usize;
        if len == 126 {
            if self.raw_in.len() < 4 {
                return Ok(Decoded::Incomplete);
            }
            len = usize::from(u16::from_be_bytes([self.raw_in[2], self.raw_in[3]]));
            offset = 4;
        } else if len == 127 {
            return Err(invalid("64-bit WebSocket lengths are not supported"));
        }
        let is_control = opcode >= 0x8;
        if is_control && (!fin || len > 125) {
            return Err(invalid(
                "invalid fragmented or oversized WebSocket control frame",
            ));
        }
        if len > MAX_FRAME_PAYLOAD {
            return Err(invalid("WebSocket frame exceeds 65535 bytes"));
        }
        let mask_len = if masked { 4 } else { 0 };
        let total = offset + mask_len + len;
        if self.raw_in.len() < total {
            return Ok(Decoded::Incomplete);
        }
        let mut payload = self.raw_in[offset + mask_len..total].to_vec();
        if masked {
            let mask = &self.raw_in[offset..offset + 4];
            for (b, m) in payload.iter_mut().zip(mask.iter().cycle()) {
                *b ^= m;
            }
        }
        self.raw_in.drain(..total);
        Ok(Decoded::Frame {
            fin,
            opcode,
            payload,
        })
    }

    fn deliver(&mut self, payload: Vec<u8>) {
        self.msg_in = payload;
        self.msg_pos = 0;
    }

    fn copy_msg(&mut self, out: &mut [u8]) -> usize {
        if out.is_empty() {
            return 0;
        }
        let n = out
            .len()
            .min(self.msg_in.len().saturating_sub(self.msg_pos));
        out[..n].copy_from_slice(&self.msg_in[self.msg_pos..self.msg_pos + n]);
        self.msg_pos += n;
        n
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    fn flush_outgoing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Self {
            inner,
            out_buf,
            out_pos,
            out_accepted_len,
            control_out,
            ..
        } = self;
        loop {
            if *out_pos < out_buf.len() {
                match Pin::new(&mut *inner).poll_write(cx, &out_buf[*out_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "WebSocket transport wrote zero bytes",
                        )))
                    }
                    Poll::Ready(Ok(n)) => {
                        *out_pos += n;
                        continue;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            out_buf.clear();
            *out_pos = 0;
            if let Some(next) = control_out.pop_front() {
                *out_buf = next;
                *out_accepted_len = 0;
                continue;
            }
            return Pin::new(&mut *inner).poll_flush(cx);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.msg_pos < this.msg_in.len() {
            let n = this.copy_msg(buf.initialize_unfilled());
            buf.advance(n);
            return Poll::Ready(Ok(()));
        }
        loop {
            match this.next_frame() {
                Err(e) => return Poll::Ready(Err(e)),
                Ok(Decoded::Frame {
                    fin,
                    opcode,
                    payload,
                }) => match opcode {
                    0x2 if !this.in_fragment => {
                        if fin {
                            this.deliver(payload);
                            let copied = this.copy_msg(buf.initialize_unfilled());
                            if copied == 0 {
                                continue;
                            }
                            buf.advance(copied);
                            return Poll::Ready(Ok(()));
                        }
                        this.in_fragment = true;
                        this.fragment_in = payload;
                    }
                    0x0 if this.in_fragment => {
                        if this.fragment_in.len().saturating_add(payload.len()) > MAX_FRAME_PAYLOAD
                        {
                            return Poll::Ready(Err(invalid(
                                "fragmented WebSocket message exceeds 65535 bytes",
                            )));
                        }
                        this.fragment_in.extend_from_slice(&payload);
                        if fin {
                            this.in_fragment = false;
                            let complete = std::mem::take(&mut this.fragment_in);
                            this.deliver(complete);
                            let copied = this.copy_msg(buf.initialize_unfilled());
                            if copied == 0 {
                                continue;
                            }
                            buf.advance(copied);
                            return Poll::Ready(Ok(()));
                        }
                    }
                    0x9 => {
                        if let Ok(pong) = this.encode_frame(0xA, &payload) {
                            this.control_out.push_back(pong);
                        }
                    }
                    0xA => {}
                    0x8 => {
                        if !this.close_sent {
                            if let Ok(close) = this.encode_frame(0x8, &[]) {
                                this.control_out.push_back(close);
                                this.close_sent = true;
                            }
                        }
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    _ => {
                        return Poll::Ready(Err(invalid(format!(
                            "unexpected WebSocket opcode {opcode:#x} (fin={fin})"
                        ))));
                    }
                },
                Ok(Decoded::Incomplete) => {
                    if this.read_eof {
                        return Poll::Ready(Ok(()));
                    }
                    let mut chunk = [0u8; 8192];
                    let mut rb = ReadBuf::new(&mut chunk);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                        Poll::Ready(Ok(())) => {
                            let n = rb.filled().len();
                            if n == 0 {
                                this.read_eof = true;
                                if this.raw_in.is_empty() {
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(unexpected_eof(
                                    "truncated WebSocket frame",
                                )));
                            }
                            if this.raw_in.len().saturating_add(n) > 2 * MAX_FRAME_PAYLOAD + 64 {
                                return Poll::Ready(Err(invalid("WebSocket read buffer overflow")));
                            }
                            this.raw_in.extend_from_slice(&chunk[..n]);
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let had_pending = this.out_pos < this.out_buf.len() || !this.control_out.is_empty();
        let accepted = this.out_accepted_len;
        match this.flush_outgoing(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        if had_pending {
            return Poll::Ready(Ok(accepted));
        }
        if buf.len() > MAX_FRAME_PAYLOAD {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "WebSocket message exceeds 65535 bytes",
            )));
        }
        let frame = match this.encode_frame(0x2, buf) {
            Ok(f) => f,
            Err(e) => return Poll::Ready(Err(e.into())),
        };
        this.out_buf = frame;
        this.out_pos = 0;
        this.out_accepted_len = buf.len();
        match this.flush_outgoing(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flush_outgoing(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.close_sent {
            if let Ok(close) = this.encode_frame(0x8, &[]) {
                this.control_out.push_back(close);
                this.close_sent = true;
            }
        }
        match this.flush_outgoing(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_vector() {
        assert_eq!(
            websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[tokio::test]
    async fn client_server_handshake_binary_echo_and_mask_enforcement() {
        let (c_io, s_io) = tokio::io::duplex(8192);
        let (c_res, s_res) = tokio::join!(
            client_handshake(c_io, "localhost:443", DEFAULT_WS_PATH),
            server_handshake(s_io, DEFAULT_WS_PATH)
        );
        let mut client = c_res.unwrap();
        let mut server = s_res.unwrap();

        let payload = vec![0xA5u8; 1400];
        client.write_all(&payload).await.unwrap();
        client.flush().await.unwrap();
        let mut got = vec![0u8; 1400];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(got, payload);

        server.write_all(b"pong-data").await.unwrap();
        server.flush().await.unwrap();
        let mut reply = [0u8; 9];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"pong-data");
    }

    #[tokio::test]
    async fn wrong_path_and_wrong_accept_fail_closed() {
        let (c_io, s_io) = tokio::io::duplex(4096);
        let (c_res, s_res) = tokio::join!(
            client_handshake(c_io, "localhost", "/wrong"),
            server_handshake(s_io, DEFAULT_WS_PATH)
        );
        assert!(c_res.is_err());
        assert!(s_res.is_err());
    }

    #[tokio::test]
    async fn unmasked_client_frame_is_rejected_by_server() {
        let (mut raw, s_io) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(server_handshake(s_io, DEFAULT_WS_PATH));
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        raw.write_all(
            format!("GET {DEFAULT_WS_PATH} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut server = server_task.await.unwrap().unwrap();
        // Unmasked binary frame (0x82, len=2, "hi") — server must reject.
        raw.write_all(&[0x82, 0x02, b'h', b'i']).await.unwrap();
        let mut buf = [0u8; 8];
        assert!(server.read(&mut buf).await.is_err());
    }
}
