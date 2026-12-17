//! ADR-017: minimal LDAPv3 client (BER codec + simple bind + subtree search +
//! StartTLS / LDAPS).
//!
//! Boundaries:
//! - Cleartext `ldap://` without StartTLS is refused before any socket opens;
//! - flow: service-account simple bind → subtree user search → **separate**
//!   simple bind as the user's DN with their password to verify it → read
//!   immutable id (`entryUUID` / `objectGUID`) + group membership;
//! - an empty user password is refused outright (never an anonymous bind);
//! - user passwords are used in-memory for the bind only and never logged.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use meshlet_domain::auth::external::{ldap_escape_filter_value, validate_ldap_transport};
use rustls::pki_types::ServerName;

const STARTTLS_OID: &str = "1.3.6.1.4.1.1466.20037";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LdapError {
    #[error("invalid LDAP configuration: {0}")]
    Config(String),
    #[error("LDAP transport error: {0}")]
    Transport(String),
    #[error("LDAP protocol error: {0}")]
    Protocol(String),
    #[error("invalid username or password")]
    InvalidCredentials,
    #[error("LDAP user search returned {0} entries (expected exactly 1)")]
    AmbiguousUser(usize),
}

#[derive(Debug, Clone)]
pub struct LdapSettings {
    pub url: String,
    pub starttls: bool,
    pub bind_dn: String,
    pub bind_password: String,
    pub user_base: String,
    /// Filter template with `{username}` or `{email}` (values RFC 4515-escaped).
    pub user_filter: String,
    pub group_attr: String,
    /// Immutable entry attribute (`entryUUID` / `objectGUID`); `"dn"` uses the DN.
    pub id_attr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdapUser {
    pub external_key: String,
    pub dn: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
}

// ---------------------------------------------------------------------------
// BER codec (X.690 subset used by LDAPv3)
// ---------------------------------------------------------------------------

fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, len as u8]
    } else {
        vec![0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]
    }
}

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 4 + content.len());
    out.push(tag);
    out.extend_from_slice(&ber_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn ber_int(tag: u8, value: i64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let mut start = 0;
    while start < 7 && bytes[start] == 0 && bytes[start + 1] & 0x80 == 0 {
        start += 1;
    }
    tlv(tag, &bytes[start..])
}

fn ber_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    tlv(0x30, &body)
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn next(&mut self) -> Result<(u8, &'a [u8]), LdapError> {
        if self.pos + 2 > self.buf.len() {
            return Err(LdapError::Protocol("truncated BER TLV".into()));
        }
        let tag = self.buf[self.pos];
        let first_len = self.buf[self.pos + 1];
        self.pos += 2;
        let len = if first_len & 0x80 == 0 {
            first_len as usize
        } else {
            let n = (first_len & 0x7f) as usize;
            if n == 0 || n > 3 || self.pos + n > self.buf.len() {
                return Err(LdapError::Protocol("unsupported BER length".into()));
            }
            let mut v = 0usize;
            for _ in 0..n {
                v = (v << 8) | self.buf[self.pos] as usize;
                self.pos += 1;
            }
            v
        };
        if self.pos + len > self.buf.len() {
            return Err(LdapError::Protocol("BER value overruns buffer".into()));
        }
        let val = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok((tag, val))
    }

    fn int(&mut self) -> Result<i64, LdapError> {
        let (tag, val) = self.next()?;
        // LDAP uses INTEGER (0x02, messageID/sizeLimit) and ENUMERATED
        // (0x0a, resultCode/scope/derefAliases) interchangeably here.
        if !matches!(tag, 0x02 | 0x0a) || val.is_empty() || val.len() > 8 {
            return Err(LdapError::Protocol(
                "expected BER INTEGER/ENUMERATED".into(),
            ));
        }
        let mut acc = 0i64;
        for b in val {
            acc = (acc << 8) | (*b as i64);
        }
        Ok(acc)
    }

    #[cfg(test)]
    fn expect_done(&self) -> Result<(), LdapError> {
        if self.pos != self.buf.len() {
            Err(LdapError::Protocol("trailing BER bytes".into()))
        } else {
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// RFC 4515 filter compiler
// ---------------------------------------------------------------------------

pub fn compile_filter(filter: &str) -> Result<Vec<u8>, LdapError> {
    let trimmed = filter.trim();
    let inner = trimmed
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| LdapError::Config(format!("filter {filter:?} must be parenthesized")))?;
    if let Some(rest) = inner.strip_prefix('&') {
        let children = split_filter_children(rest)?;
        let mut parts = Vec::new();
        for c in children {
            parts.push(compile_filter(&c)?);
        }
        return Ok(tlv(0xa0, &parts.concat()));
    }
    if let Some(rest) = inner.strip_prefix('|') {
        let children = split_filter_children(rest)?;
        let mut parts = Vec::new();
        for c in children {
            parts.push(compile_filter(&c)?);
        }
        return Ok(tlv(0xa1, &parts.concat()));
    }
    if let Some(rest) = inner.strip_prefix('!') {
        let child = compile_filter(rest)?;
        return Ok(tlv(0xa2, &child));
    }
    let (attr, value) = inner
        .split_once('=')
        .ok_or_else(|| LdapError::Config(format!("malformed equality filter {filter:?}")))?;
    if attr.is_empty() {
        return Err(LdapError::Config("empty filter attribute".into()));
    }
    if value == "*" {
        return Ok(tlv(0x87, attr.as_bytes()));
    }
    if value.contains('*') {
        return Err(LdapError::Config(
            "substring filters are not needed for exact user lookup".into(),
        ));
    }
    let unescaped = unescape_filter_value(value)?;
    Ok(tlv(
        0xa3,
        &ber_seq(&[tlv(0x04, attr.as_bytes()), tlv(0x04, &unescaped)]),
    ))
}

fn split_filter_children(raw: &str) -> Result<Vec<String>, LdapError> {
    let mut out = Vec::new();
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'(' {
            return Err(LdapError::Config("expected '(' in composite filter".into()));
        }
        let start = i;
        let mut depth = 0usize;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b'(' => {
                    depth += 1;
                    i += 1;
                }
                b')' => {
                    depth = depth.saturating_sub(1);
                    i += 1;
                    if depth == 0 {
                        break;
                    }
                }
                _ => i += 1,
            }
        }
        if depth != 0 || i > bytes.len() {
            return Err(LdapError::Config("unbalanced filter parentheses".into()));
        }
        out.push(raw[start..i].to_string());
    }
    if out.is_empty() {
        return Err(LdapError::Config("empty composite filter".into()));
    }
    Ok(out)
}

fn unescape_filter_value(raw: &str) -> Result<Vec<u8>, LdapError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 2 >= bytes.len() {
                return Err(LdapError::Config("truncated filter escape".into()));
            }
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                .map_err(|_| LdapError::Config("bad filter escape".into()))?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| LdapError::Config("bad hex escape".into()))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// LDAP messages
// ---------------------------------------------------------------------------

fn ldap_message(msg_id: i64, protocol_op: Vec<u8>) -> Vec<u8> {
    ber_seq(&[ber_int(0x02, msg_id), protocol_op])
}

fn bind_request(msg_id: i64, dn: &str, password: &str) -> Vec<u8> {
    ldap_message(
        msg_id,
        tlv(
            0x60,
            &ber_seq(&[
                ber_int(0x02, 3),
                tlv(0x04, dn.as_bytes()),
                tlv(0x80, password.as_bytes()),
            ]),
        ),
    )
}

fn starttls_request(msg_id: i64) -> Vec<u8> {
    ldap_message(msg_id, tlv(0x77, &tlv(0x80, STARTTLS_OID.as_bytes())))
}

fn search_request(
    msg_id: i64,
    base: &str,
    filter: &[u8],
    attrs: &[&str],
) -> Result<Vec<u8>, LdapError> {
    let attr_list: Vec<Vec<u8>> = attrs.iter().map(|a| tlv(0x04, a.as_bytes())).collect();
    Ok(ldap_message(
        msg_id,
        tlv(
            0x63,
            &[
                tlv(0x04, base.as_bytes()),
                ber_int(0x0a, 2), // wholeSubtree
                ber_int(0x0a, 0), // neverDerefAliases
                ber_int(0x02, 10),
                ber_int(0x02, 10),
                tlv(0x01, &[0xff]), // typesOnly = FALSE
                filter.to_vec(),
                ber_seq(&attr_list),
            ]
            .concat(),
        ),
    ))
}

fn unbind_request(msg_id: i64) -> Vec<u8> {
    ldap_message(msg_id, tlv(0x42, &[]))
}

struct LdapResult {
    code: i64,
    diagnostic: String,
}

fn parse_ldap_result(
    actual_tag: u8,
    expected_tag: u8,
    body: &[u8],
) -> Result<LdapResult, LdapError> {
    if actual_tag != expected_tag {
        return Err(LdapError::Protocol(format!(
            "expected LDAP op tag {expected_tag:#x}, got {actual_tag:#x}"
        )));
    }
    // LDAPResult ::= SEQUENCE { resultCode ENUMERATED, matchedDN, diagnosticMessage }
    let mut outer = Reader::new(body);
    let (seq_tag, seq_body) = outer.next()?;
    if seq_tag != 0x30 {
        return Err(LdapError::Protocol(
            "LDAP result body is not a SEQUENCE".into(),
        ));
    }
    let mut inner = Reader::new(seq_body);
    let code = inner.int()?;
    let (_, _matched_dn) = inner.next()?;
    let (_, diag) = inner.next()?;
    Ok(LdapResult {
        code,
        diagnostic: String::from_utf8_lossy(diag).into_owned(),
    })
}

#[derive(Debug)]
struct SearchEntry {
    dn: String,
    attrs: Vec<(String, Vec<Vec<u8>>)>,
}

fn parse_search_entry(body: &[u8]) -> Result<SearchEntry, LdapError> {
    let mut inner = Reader::new(body);
    let (_, dn) = inner.next()?;
    let (_, attrs_body) = inner.next()?;
    let mut attrs_reader = Reader::new(attrs_body);
    let mut attrs = Vec::new();
    while attrs_reader.pos < attrs_body.len() {
        let (_, pa) = attrs_reader.next()?;
        let mut pa_r = Reader::new(pa);
        let (_, name) = pa_r.next()?;
        let (_, vals) = pa_r.next()?;
        let mut vals_r = Reader::new(vals);
        let mut values = Vec::new();
        while vals_r.pos < vals.len() {
            let (_, v) = vals_r.next()?;
            values.push(v.to_vec());
        }
        attrs.push((String::from_utf8_lossy(name).into_owned(), values));
    }
    Ok(SearchEntry {
        dn: String::from_utf8_lossy(dn).into_owned(),
        attrs,
    })
}

// ---------------------------------------------------------------------------
// Transport (cleartext socket → optional StartTLS → rustls)
// ---------------------------------------------------------------------------

enum LdapStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for LdapStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            LdapStream::Plain(s) => s.read(buf),
            LdapStream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for LdapStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            LdapStream::Plain(s) => s.write(buf),
            LdapStream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            LdapStream::Plain(s) => s.flush(),
            LdapStream::Tls(s) => s.flush(),
        }
    }
}

fn tls_config() -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Explicit provider selection: under workspace feature unification both
    // `ring` and `aws-lc-rs` may be enabled, where `builder()` panics.
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports TLS 1.2/1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

fn wrap_tls(stream: TcpStream, host: &str) -> Result<LdapStream, LdapError> {
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|e| LdapError::Transport(format!("invalid LDAP TLS server name {host:?}: {e}")))?;
    let conn = rustls::ClientConnection::new(tls_config(), server_name)
        .map_err(|e| LdapError::Transport(format!("TLS init failed: {e}")))?;
    Ok(LdapStream::Tls(Box::new(rustls::StreamOwned::new(
        conn, stream,
    ))))
}

struct LdapConn {
    stream: LdapStream,
    next_id: i64,
}

impl LdapConn {
    fn connect(settings: &LdapSettings) -> Result<Self, LdapError> {
        validate_ldap_transport(&settings.url, settings.starttls).map_err(LdapError::Config)?;
        let parsed = url::Url::parse(&settings.url)
            .map_err(|e| LdapError::Config(format!("invalid ldap_url: {e}")))?;
        let host = parsed
            .host_str()
            .ok_or_else(|| LdapError::Config("ldap_url missing host".into()))?;
        let is_ldaps = parsed.scheme() == "ldaps";
        let port = parsed.port().unwrap_or(if is_ldaps { 636 } else { 389 });
        let addr = (host, port)
            .to_socket_addrs()
            .map_err(|e| LdapError::Transport(format!("resolve {host}: {e}")))?
            .next()
            .ok_or_else(|| LdapError::Transport("no address resolved".into()))?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .map_err(|e| LdapError::Transport(format!("connect {host}:{port}: {e}")))?;
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
        let mut stream = if is_ldaps {
            wrap_tls(tcp, host)?
        } else {
            LdapStream::Plain(tcp)
        };
        if settings.starttls {
            write_all(&mut stream, &starttls_request(1))?;
            let (_, tag, op) = read_message(&mut stream)?;
            let res = parse_ldap_result(tag, 0x78, &op)?;
            if res.code != 0 {
                return Err(LdapError::Transport(format!(
                    "StartTLS refused (resultCode {}): {}",
                    res.code, res.diagnostic
                )));
            }
            let plain = match stream {
                LdapStream::Plain(s) => s,
                LdapStream::Tls(_) => unreachable!(),
            };
            stream = wrap_tls(plain, host)?;
        }
        Ok(Self { stream, next_id: 2 })
    }

    fn roundtrip(&mut self, msg: &[u8]) -> Result<(i64, u8, Vec<u8>), LdapError> {
        write_all(&mut self.stream, msg)?;
        let (id, tag, op) = read_message(&mut self.stream)?;
        Ok((id, tag, op))
    }

    fn bind(&mut self, dn: &str, password: &str, is_user_bind: bool) -> Result<(), LdapError> {
        let id = self.next_id;
        self.next_id += 1;
        let (_, tag, op) = self.roundtrip(&bind_request(id, dn, password))?;
        let res = parse_ldap_result(tag, 0x61, &op)?;
        if res.code == 0 {
            return Ok(());
        }
        if is_user_bind && matches!(res.code, 49 | 48 | 53) {
            return Err(LdapError::InvalidCredentials);
        }
        Err(LdapError::Transport(format!(
            "LDAP bind failed (resultCode {}): {}",
            res.code, res.diagnostic
        )))
    }

    fn search_one(
        &mut self,
        base: &str,
        filter: &[u8],
        attrs: &[&str],
    ) -> Result<Vec<SearchEntry>, LdapError> {
        let id = self.next_id;
        self.next_id += 1;
        write_all(&mut self.stream, &search_request(id, base, filter, attrs)?)?;
        let mut entries = Vec::new();
        loop {
            let (resp_id, tag, op) = read_message(&mut self.stream)?;
            if resp_id != id {
                continue;
            }
            match tag {
                0x64 => entries.push(parse_search_entry(&op)?),
                0x65 => {
                    let res = parse_ldap_result(tag, 0x65, &op)?;
                    if res.code != 0 {
                        return Err(LdapError::Transport(format!(
                            "LDAP search failed (resultCode {}): {}",
                            res.code, res.diagnostic
                        )));
                    }
                    return Ok(entries);
                }
                _ => {
                    return Err(LdapError::Protocol(format!(
                        "unexpected search op tag {tag:#x}"
                    )))
                }
            }
        }
    }

    fn unbind(mut self) {
        let _ = write_all(&mut self.stream, &unbind_request(self.next_id));
    }
}

fn write_all(stream: &mut LdapStream, bytes: &[u8]) -> Result<(), LdapError> {
    stream
        .write_all(bytes)
        .and_then(|_| stream.flush())
        .map_err(|e| LdapError::Transport(e.to_string()))
}

fn read_message(stream: &mut LdapStream) -> Result<(i64, u8, Vec<u8>), LdapError> {
    let mut head = [0u8; 2];
    stream
        .read_exact(&mut head)
        .map_err(|e| LdapError::Transport(e.to_string()))?;
    if head[0] != 0x30 {
        return Err(LdapError::Protocol("LDAPMessage is not a SEQUENCE".into()));
    }
    let mut len_buf = Vec::new();
    let total = if head[1] & 0x80 == 0 {
        head[1] as usize
    } else {
        let n = (head[1] & 0x7f) as usize;
        if n == 0 || n > 3 {
            return Err(LdapError::Protocol("unsupported LDAPMessage length".into()));
        }
        let mut ext = vec![0u8; n];
        stream
            .read_exact(&mut ext)
            .map_err(|e| LdapError::Transport(e.to_string()))?;
        let mut v = 0usize;
        for b in &ext {
            v = (v << 8) | *b as usize;
        }
        len_buf = ext;
        v
    };
    if total > 1024 * 1024 {
        return Err(LdapError::Protocol("LDAPMessage exceeds 1 MiB cap".into()));
    }
    let mut body = vec![0u8; total];
    stream
        .read_exact(&mut body)
        .map_err(|e| LdapError::Transport(e.to_string()))?;
    let mut full = vec![0x30, head[1]];
    full.extend_from_slice(&len_buf);
    full.extend_from_slice(&body);
    let mut outer = Reader::new(&full);
    let (_, seq) = outer.next()?;
    let mut r = Reader::new(seq);
    let id = r.int()?;
    let (tag, op) = r.next()?;
    Ok((id, tag, op.to_vec()))
}

/// Health probe (`POST .../providers/{id}/test`): connect (+ StartTLS when
/// configured) and verify the service-account bind, then unbind.
pub fn test_ldap_connection(settings: &LdapSettings) -> Result<(), String> {
    let mut conn = LdapConn::connect(settings).map_err(|e| e.to_string())?;
    if !settings.bind_dn.is_empty() {
        conn.bind(&settings.bind_dn, &settings.bind_password, false)
            .map_err(|e| e.to_string())?;
    }
    conn.unbind();
    Ok(())
}

/// Authenticate a user against LDAP and return its immutable identity +
/// groups. Never logs or persists `password`.
pub fn authenticate_ldap(
    settings: &LdapSettings,
    username: &str,
    password: &str,
) -> Result<LdapUser, LdapError> {
    if password.is_empty() {
        // RFC 4511: a simple bind with a DN and empty password is an
        // *unauthenticated* bind, not a credential check — always refuse.
        return Err(LdapError::InvalidCredentials);
    }
    let filter = settings
        .user_filter
        .replace("{username}", &ldap_escape_filter_value(username))
        .replace("{email}", &ldap_escape_filter_value(username));
    let compiled = compile_filter(&filter)?;
    let id_attr = settings.id_attr.trim();
    let mut attr_names = vec!["mail", "displayName", "cn", settings.group_attr.as_str()];
    if !id_attr.is_empty() && id_attr != "dn" {
        attr_names.push(id_attr);
    }

    let mut conn = LdapConn::connect(settings)?;
    let entry = search_ldap_user(&mut conn, settings, &compiled, &attr_names)?;
    conn.unbind();
    let entry = finish_ldap_user(entry, settings, id_attr)?;

    // Verify the user's password with a fresh simple bind as their DN.
    let mut user_conn = LdapConn::connect(settings)?;
    let verified = verify_ldap_user_password(&mut user_conn, &entry.dn, password);
    user_conn.unbind();
    verified?;
    Ok(entry)
}

fn search_ldap_user(
    conn: &mut LdapConn,
    settings: &LdapSettings,
    compiled: &[u8],
    attr_names: &[&str],
) -> Result<SearchEntry, LdapError> {
    if !settings.bind_dn.is_empty() {
        conn.bind(&settings.bind_dn, &settings.bind_password, false)?;
    }
    let mut entries = conn.search_one(&settings.user_base, compiled, attr_names)?;
    if entries.len() != 1 {
        return Err(LdapError::AmbiguousUser(entries.len()));
    }
    Ok(entries.remove(0))
}

fn verify_ldap_user_password(
    conn: &mut LdapConn,
    dn: &str,
    password: &str,
) -> Result<(), LdapError> {
    if password.is_empty() {
        return Err(LdapError::InvalidCredentials);
    }
    conn.bind(dn, password, true)
}

fn finish_ldap_user(
    entry: SearchEntry,
    settings: &LdapSettings,
    id_attr: &str,
) -> Result<LdapUser, LdapError> {
    let attr = |name: &str| -> Vec<Vec<u8>> {
        entry
            .attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let first_string = |name: &str| -> Option<String> {
        attr(name)
            .into_iter()
            .next()
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .filter(|s| !s.trim().is_empty())
    };
    let external_key = if id_attr.is_empty() || id_attr == "dn" {
        entry.dn.clone()
    } else {
        let raw = attr(id_attr);
        let Some(first) = raw.first() else {
            return Err(LdapError::Protocol(format!(
                "LDAP entry is missing immutable id attribute {id_attr:?}"
            )));
        };
        if id_attr.eq_ignore_ascii_case("objectGUID") {
            // AD objectGUID is 16 raw bytes; hex-encode so it is stable text.
            first.iter().map(|b| format!("{b:02x}")).collect()
        } else {
            String::from_utf8_lossy(first).into_owned()
        }
    };
    let groups = attr(&settings.group_attr)
        .into_iter()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect();
    Ok(LdapUser {
        external_key,
        dn: entry.dn,
        email: first_string("mail"),
        display_name: first_string("displayName").or_else(|| first_string("cn")),
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn ber_length_roundtrip_and_filter_escaping() {
        for len in [0usize, 1, 127, 128, 255, 256, 65535, 65536] {
            let encoded = tlv(0x04, &vec![0xAB; len]);
            let mut r = Reader::new(&encoded);
            let (tag, val) = r.next().unwrap();
            assert_eq!(tag, 0x04);
            assert_eq!(val.len(), len);
            r.expect_done().unwrap();
        }
        // Escaped quote/paren/star compiles to literal bytes, not filter syntax.
        let compiled = compile_filter(r"(&(uid=alice\2a\29\28)(objectClass=person))").unwrap();
        let mut outer = Reader::new(&compiled);
        let (tag, body) = outer.next().unwrap();
        assert_eq!(tag, 0xa0);
        let mut and_r = Reader::new(body);
        let (_, eq1) = and_r.next().unwrap();
        let mut eq_r = Reader::new(eq1);
        let (_, ava) = eq_r.next().unwrap();
        let mut ava_r = Reader::new(ava);
        assert_eq!(ava_r.next().unwrap().1, b"uid");
        assert_eq!(ava_r.next().unwrap().1, b"alice*)(");
    }

    #[test]
    fn cleartext_and_empty_password_refused_before_network() {
        let mut s = LdapSettings {
            url: "ldap://127.0.0.1:1".into(),
            starttls: false,
            bind_dn: "cn=svc".into(),
            bind_password: "svc-pw".into(),
            user_base: "ou=people,dc=corp".into(),
            user_filter: "(uid={username})".into(),
            group_attr: "memberOf".into(),
            id_attr: "entryUUID".into(),
        };
        assert!(matches!(
            authenticate_ldap(&s, "alice", "pw"),
            Err(LdapError::Config(_))
        ));
        s.starttls = true;
        assert_eq!(
            authenticate_ldap(&s, "alice", ""),
            Err(LdapError::InvalidCredentials)
        );
    }

    fn bind_response(msg_id: i64, code: i64) -> Vec<u8> {
        ldap_message(
            msg_id,
            tlv(
                0x61,
                &ber_seq(&[
                    ber_int(0x0a, code),
                    tlv(0x04, b""),
                    tlv(
                        0x04,
                        if code == 0 {
                            b"ok"
                        } else {
                            b"invalidCredentials"
                        },
                    ),
                ]),
            ),
        )
    }

    fn search_done(msg_id: i64) -> Vec<u8> {
        ldap_message(
            msg_id,
            tlv(
                0x65,
                &ber_seq(&[ber_int(0x0a, 0), tlv(0x04, b""), tlv(0x04, b"")]),
            ),
        )
    }

    fn search_entry(msg_id: i64) -> Vec<u8> {
        let attr = |name: &str, vals: &[&str]| {
            ber_seq(&[
                tlv(0x04, name.as_bytes()),
                tlv(
                    0x31,
                    &vals
                        .iter()
                        .map(|v| tlv(0x04, v.as_bytes()))
                        .collect::<Vec<_>>()
                        .concat(),
                ),
            ])
        };
        ldap_message(
            msg_id,
            tlv(
                0x64,
                &[
                    tlv(0x04, b"uid=alice,ou=people,dc=corp"),
                    ber_seq(&[
                        attr("entryUUID", &["uuid-alice-1"]),
                        attr("mail", &["alice@corp.example"]),
                        attr("memberOf", &["cn=mesh-admins,dc=corp", "cn=vpn,dc=corp"]),
                    ]),
                ]
                .concat(),
            ),
        )
    }

    #[test]
    fn mock_ldap_search_and_user_bind_over_real_sockets() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            // Connection 1: service bind → search → unbind.
            let (s1, _) = listener.accept().unwrap();
            let mut c1 = LdapStream::Plain(s1);
            let (id1, tag1, _) = read_message(&mut c1).unwrap();
            assert_eq!(tag1, 0x60, "first op must be service BindRequest");
            write_all(&mut c1, &bind_response(id1, 0)).unwrap();
            let (id2, tag2, _) = read_message(&mut c1).unwrap();
            assert_eq!(tag2, 0x63, "second op must be SearchRequest");
            write_all(&mut c1, &search_entry(id2)).unwrap();
            write_all(&mut c1, &search_done(id2)).unwrap();
            let (_, tag3, _) = read_message(&mut c1).unwrap();
            assert_eq!(tag3, 0x42, "client unbinds after search");

            // Connections 2 & 3: user bind (wrong → 49, right → 0).
            for password in [b"wrong-pw".as_slice(), b"alice-pw".as_slice()] {
                let (s2, _) = listener.accept().unwrap();
                let mut c2 = LdapStream::Plain(s2);
                let (id, tag, op) = read_message(&mut c2).unwrap();
                assert_eq!(tag, 0x60);
                let mut r = Reader::new(&op);
                let (_, body) = r.next().unwrap();
                let mut br = Reader::new(body);
                br.int().unwrap();
                assert_eq!(br.next().unwrap().1, b"uid=alice,ou=people,dc=corp");
                let pw = br.next().unwrap().1;
                let ok = pw == b"alice-pw";
                assert_eq!(ok, password == b"alice-pw");
                write_all(&mut c2, &bind_response(id, if ok { 0 } else { 49 })).unwrap();
                let _ = read_message(&mut c2);
            }
        });

        let settings = LdapSettings {
            url: "ldap://127.0.0.1:389".into(),
            starttls: true,
            bind_dn: "cn=svc,dc=corp".into(),
            bind_password: "svc-secret".into(),
            user_base: "ou=people,dc=corp".into(),
            user_filter: "(uid={username})".into(),
            group_attr: "memberOf".into(),
            id_attr: "entryUUID".into(),
        };
        let filter = compile_filter("(uid=alice)").unwrap();
        let attrs = ["mail", "displayName", "cn", "memberOf", "entryUUID"];

        // 1. Service bind + search over the wire.
        let mut c1 = LdapConn {
            stream: LdapStream::Plain(TcpStream::connect(addr).unwrap()),
            next_id: 2,
        };
        let entry = search_ldap_user(&mut c1, &settings, &filter, &attrs).unwrap();
        c1.unbind();
        let user = finish_ldap_user(entry, &settings, "entryUUID").unwrap();
        assert_eq!(user.external_key, "uuid-alice-1");
        assert_eq!(user.email.as_deref(), Some("alice@corp.example"));
        assert_eq!(
            user.groups,
            vec!["cn=mesh-admins,dc=corp", "cn=vpn,dc=corp"]
        );

        // 2. Wrong user password → InvalidCredentials (resultCode 49).
        let mut c2 = LdapConn {
            stream: LdapStream::Plain(TcpStream::connect(addr).unwrap()),
            next_id: 2,
        };
        let bad = verify_ldap_user_password(&mut c2, &user.dn, "wrong-pw");
        c2.unbind();
        assert_eq!(bad.unwrap_err(), LdapError::InvalidCredentials);

        // 3. Correct user password → Ok.
        let mut c3 = LdapConn {
            stream: LdapStream::Plain(TcpStream::connect(addr).unwrap()),
            next_id: 2,
        };
        let good = verify_ldap_user_password(&mut c3, &user.dn, "alice-pw");
        c3.unbind();
        assert!(good.is_ok());
        server.join().unwrap();
    }
}
