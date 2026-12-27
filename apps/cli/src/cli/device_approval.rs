//! Device registration approval (`meshlet device ...`) — the CLI surface of the
//! console approval queue, so an agent or script can approve/deny a pending
//! enrollment without a browser session.
//!
//! Server/token resolution mirrors the task commands: `--server` >
//! `MESHLET_SERVER` > `agent.toml`, and `--token` > `MESHLET_TOKEN` >
//! `agent.toml` (`mlt_` API token with at least `read` scope; `approve`/`deny`
//! need `write`).

use std::collections::HashMap;

use crate::cli::task_client::{parse_flags, task_request, task_server, task_token};

/// `meshlet device ls --network <id>`: pending + recent registrations.
pub(crate) fn cmd_device_ls(args: &[String]) {
    let (flags, _positional) = parse_flags(args);
    let network = flag_or(&flags, "network", "device ls requires --network <id>");
    let server = task_server(&flags);
    let token = task_token(&flags);
    match task_request(
        "GET",
        &server,
        &token,
        &format!("/networks/{network}/registrations"),
        None,
    ) {
        Ok(list) => {
            let rows = list
                .get("registrations")
                .or_else(|| list.get("devices"))
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            if rows.is_empty() {
                println!("no registrations in {network}");
                return;
            }
            println!("id\tname\tplatform\tpublic_key\trequested_at");
            for row in rows {
                println!(
                    "{}\t{}\t{}\t{}\t{}",
                    row["id"].as_str().unwrap_or(""),
                    row["name"].as_str().unwrap_or(""),
                    row["platform"].as_str().unwrap_or(""),
                    row["public_key"].as_str().unwrap_or(""),
                    row["requested_at"].as_str().unwrap_or(""),
                );
            }
        }
        Err(error) => fail(&error),
    }
}

/// `meshlet device approve --network <id> --device <device-id> [--target <device-id>]`
/// `--target` approves a recovery enrollment on top of an existing identity.
pub(crate) fn cmd_device_approve(args: &[String]) {
    let (flags, _positional) = parse_flags(args);
    let network = flag_or(&flags, "network", "device approve requires --network <id>");
    let device = flag_or(
        &flags,
        "device",
        "device approve requires --device <device-id>",
    );
    let server = task_server(&flags);
    let token = task_token(&flags);
    let mut path = format!("/networks/{network}/devices/{device}/approve");
    if let Some(target) = required_flag(&flags, "target") {
        path.push_str(&format!("?replace={}", urlencode(&target)));
    }
    match task_request("POST", &server, &token, &path, Some(serde_json::json!({}))) {
        Ok(device_view) => {
            println!(
                "approved {} ({})",
                device_view["id"].as_str().unwrap_or(&device),
                device_view["name"].as_str().unwrap_or("")
            );
        }
        Err(error) => fail(&error),
    }
}

/// Percent-encode a query value. Device ids are hex, but never assume that — a
/// `?` or `&` in the value would otherwise inject a second parameter.
fn urlencode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'~' => out.push(byte as char),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// `meshlet device deny --network <id> --device <device-id>`.
pub(crate) fn cmd_device_deny(args: &[String]) {
    let (flags, _positional) = parse_flags(args);
    let network = flag_or(&flags, "network", "device deny requires --network <id>");
    let device = flag_or(
        &flags,
        "device",
        "device deny requires --device <device-id>",
    );
    let server = task_server(&flags);
    let token = task_token(&flags);
    match task_request(
        "POST",
        &server,
        &token,
        &format!("/networks/{network}/devices/{device}/deny"),
        Some(serde_json::json!({})),
    ) {
        Ok(_) => println!("denied {device}"),
        Err(error) => fail(&error),
    }
}

fn flag_or(flags: &HashMap<String, String>, name: &str, message: &str) -> String {
    match required_flag(flags, name) {
        Some(value) => value,
        None => fail(message),
    }
}

/// A flag's value, or `None` when it is absent **or blank** (whitespace only):
/// such a value would build a malformed request path, so it must behave like a
/// missing flag and the caller names the missing requirement.
fn required_flag(flags: &HashMap<String, String>, name: &str) -> Option<String> {
    flags
        .get(name)
        .filter(|value| !value.trim().is_empty())
        .cloned()
}

fn fail(message: &str) -> ! {
    eprintln!("error: {message}");
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn a_blank_flag_value_counts_as_absent() {
        // A blank value would build a malformed request path, so it must
        // behave exactly like a missing flag.
        assert_eq!(
            required_flag(&flags(&[("network", "net-1")]), "network").as_deref(),
            Some("net-1")
        );
        assert_eq!(required_flag(&flags(&[("network", "")]), "network"), None);
        assert_eq!(required_flag(&flags(&[("network", "  ")]), "network"), None);
        assert_eq!(required_flag(&flags(&[]), "target"), None);
    }

    #[test]
    fn urlencode_never_allows_parameter_injection() {
        assert_eq!(urlencode("dev-reg-7"), "dev-reg-7");
        assert_eq!(urlencode("a/b c"), "a%2Fb%20c");
        // `?` and `&` are the two characters that would otherwise start a
        // second query parameter.
        assert_eq!(urlencode("a?b"), "a%3Fb");
        assert_eq!(urlencode("a&b"), "a%26b");
        assert_eq!(urlencode("中"), "%E4%B8%AD");
    }
}
