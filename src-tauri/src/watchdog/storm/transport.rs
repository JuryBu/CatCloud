use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{is_existing_transport_network_error, normalize_relay_endpoint};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Operation {
    Dial,
    Read,
    Write,
}

impl Operation {
    fn word(self) -> &'static str {
        match self {
            Self::Dial => "dial",
            Self::Read => "read",
            Self::Write => "write",
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct TransportError<'payload> {
    operation: Operation,
    peer: Option<&'payload str>,
    cause: &'payload str,
}

impl TransportError<'_> {
    pub(super) fn is_io(self) -> bool {
        self.operation != Operation::Dial
    }

    pub(super) fn relay_endpoint(self) -> Option<String> {
        if !(is_existing_transport_network_error(self.cause)
            || self.is_io() && is_local_close(self.cause)
            || self.cause.contains("forcibly closed by the remote host"))
        {
            return None;
        }
        let peer = self.peer?.trim_matches(['"', '\'', '(', ')', ',', ';']);
        let (host, port) = peer.rsplit_once(':')?;
        let host = match host.strip_prefix('[') {
            Some(bracketed) => bracketed
                .strip_suffix(']')
                .filter(|host| host.contains(':'))?,
            None => host,
        };
        if !port.bytes().all(|byte| byte.is_ascii_digit()) || !is_remote_host(host) {
            return None;
        }
        let port = port.parse::<u16>().ok()?;
        (port != 0).then(|| normalize_relay_endpoint(host, port))
    }
}

pub(super) fn is_network_protocol(protocol: &str) -> bool {
    ["tcp", "tcp4", "tcp6", "udp", "udp4", "udp6"]
        .iter()
        .any(|known| protocol.eq_ignore_ascii_case(known))
}

pub(super) fn dial_log_tail(payload: &str) -> Option<&str> {
    payload
        .match_indices("dial")
        .find_map(|(start, word)| operation_tail(payload, start, word))
}

pub(super) fn innermost_error(payload: &str) -> Option<TransportError<'_>> {
    let (_, operation, details) = [Operation::Dial, Operation::Read, Operation::Write]
        .into_iter()
        .filter_map(|operation| {
            payload
                .rmatch_indices(operation.word())
                .find_map(|(start, word)| {
                    let tail = operation_tail(payload, start, word)?;
                    let (protocol, details) = split_word(tail);
                    is_network_protocol(protocol.trim_end_matches(':'))
                        .then_some((start, operation, details))
                })
        })
        .max_by_key(|(start, _, _)| *start)?;

    let (first, rest) = split_word(details);
    let (address, rest, has_remote) = if let Some((source, peer)) = first.rsplit_once("->") {
        let (peer, rest) = if peer.is_empty() {
            split_word(rest)
        } else {
            (peer, rest)
        };
        (peer, rest, !source.is_empty() && !source.ends_with('-'))
    } else if let Some(peer) = rest.strip_prefix("->") {
        let (peer, rest) = split_word(peer.trim_start());
        (peer, rest, !first.is_empty())
    } else {
        (first, rest, operation == Operation::Dial)
    };
    let address = address.trim_end_matches(['"', '\'', ')', ',', ';']);
    let (peer, cause) = if let Some(peer) = address.strip_suffix(':') {
        (Some(peer), rest)
    } else if let Some(cause) = rest.strip_prefix(':') {
        (Some(address), cause.trim_start())
    } else {
        (None, "")
    };
    let peer = peer.filter(|_| has_remote && !contains_dns_lookup(payload));
    Some(TransportError {
        operation,
        peer,
        cause,
    })
}

pub(super) fn is_planned_io_close(payload: &str, error: Option<TransportError<'_>>) -> bool {
    match error {
        Some(error) => error.is_io() && is_local_close(error.cause),
        None => matches!(
            terminal_cause(payload),
            "read/write on closed pipe" | "read on closed pipe" | "write on closed pipe"
        ),
    }
}

fn is_local_close(cause: &str) -> bool {
    matches!(
        terminal_cause(cause),
        "use of closed network connection"
            | "closed network connection"
            | "read/write on closed pipe"
            | "read on closed pipe"
            | "write on closed pipe"
            | "closed pipe"
    )
}

fn terminal_cause(payload: &str) -> &str {
    payload
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .trim_matches([' ', '\t', '\r', '\n', '"', '\'', '(', ')', ',', ';', '.'])
}

fn operation_tail<'payload>(
    payload: &'payload str,
    start: usize,
    word: &str,
) -> Option<&'payload str> {
    if start > 0 {
        let previous = payload.as_bytes()[start - 1];
        if !(previous.is_ascii_whitespace() || matches!(previous, b':' | b'(' | b'\'' | b'"')) {
            return None;
        }
    }
    Some(
        payload[start + word.len()..]
            .strip_prefix(char::is_whitespace)?
            .trim_start(),
    )
}

fn split_word(payload: &str) -> (&str, &str) {
    let end = payload.find(char::is_whitespace).unwrap_or(payload.len());
    (&payload[..end], payload[end..].trim_start())
}

fn contains_dns_lookup(payload: &str) -> bool {
    let error = payload
        .split_once(" error: ")
        .map_or(payload, |(_, error)| error);
    error.match_indices("lookup").any(|(start, word)| {
        operation_tail(error, start, word).is_some_and(|tail| {
            let (hostname, rest) = split_word(tail);
            !hostname.is_empty() && (hostname.ends_with(':') || rest.starts_with("on "))
        })
    })
}

fn is_remote_host(host: &str) -> bool {
    if let Some((address, zone)) = host.split_once('%') {
        return !zone.is_empty()
            && zone.bytes().all(is_hostname_byte)
            && address.parse::<Ipv6Addr>().is_ok_and(is_remote_ipv6);
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => is_remote_ipv4(address),
        Ok(IpAddr::V6(address)) => is_remote_ipv6(address),
        Err(_) => {
            let dns_name = host.trim_end_matches('.');
            !matches!(dns_name, "" | "localhost")
                && dns_name.split('.').all(|label| {
                    label.bytes().any(|byte| byte.is_ascii_alphanumeric())
                        && label.bytes().all(is_hostname_byte)
                })
        }
    }
}

fn is_hostname_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

fn is_remote_ipv4(address: Ipv4Addr) -> bool {
    let octets = address.octets();
    !(address.is_loopback()
        || address.is_unspecified()
        || address.is_private()
        || address.is_link_local()
        || address.is_multicast()
        || address.is_broadcast()
        || (octets[0] == 198 && matches!(octets[1], 18 | 19)))
}

fn is_remote_ipv6(address: Ipv6Addr) -> bool {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return is_remote_ipv4(mapped);
    }
    !(address.is_loopback()
        || address.is_unspecified()
        || address.is_unique_local()
        || address.is_unicast_link_local()
        || address.is_multicast())
}
