//! `startos.internal`: the name StartOS gives its container bridge.
//!
//! SDK 5.0.0 names the bridge address of a dependency `startos.internal:<port>` where earlier
//! ones gave `10.0.3.1:<port>`. A name proves nothing about where it leads, so this is the one
//! name accepted where a private IP literal is asked for, and it is never handed to anything
//! that looks it up by itself: every direct connection asks [`addrs`] and dials what it returns.
//! Checking the name once and connecting to it later would leave the two free to differ.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// The one accepted name, in this exact spelling.
pub const STARTOS_HOST: &str = "startos.internal";

/// The bridge's address, fixed by StartOS. Only for telling that a saved address and
/// [`STARTOS_HOST`] mean the same box; a connection goes where the name leads.
const STARTOS_BRIDGE_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 3, 1));

/// Is `host` the StartOS box this app runs on: its bridge, by name or by address?
pub fn is_startos_host(host: &str) -> bool {
    host == STARTOS_HOST || host.parse() == Ok(STARTOS_BRIDGE_IP)
}

/// The `ip:port` an own node's `host:port` stands for, to compare two of them: the bridge's
/// name and its address are the same box. `None` for any other name. Not for connecting.
pub fn own_node_addr(authority: &str) -> Option<SocketAddr> {
    match startos_port(authority) {
        Some(port) => Some(SocketAddr::new(STARTOS_BRIDGE_IP, port)),
        None => authority.parse().ok(),
    }
}

/// The port of a `startos.internal:<port>` authority; `None` for anything else.
pub fn startos_port(authority: &str) -> Option<u16> {
    let port = authority.strip_prefix(STARTOS_HOST)?.strip_prefix(':')?;
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse().ok().filter(|p| *p != 0)
}

/// Where `startos.internal:<port>` leads right now: one lookup, refused unless every address
/// is private. IPv4 first. Connect to these addresses, never to the name.
pub(crate) fn addrs(port: u16) -> Result<Vec<SocketAddr>, String> {
    let mut found = lookup(port).map_err(|e| format!("{STARTOS_HOST} could not be looked up: {e}"))?;
    if found.is_empty() {
        return Err(format!("{STARTOS_HOST} has no address"));
    }
    if let Some(public) = found.iter().find(|a| !crate::backend::is_private_ip(a.ip())) {
        return Err(format!(
            "{STARTOS_HOST} leads to a public address ({}), not to this StartOS box; nothing was sent to it",
            public.ip()
        ));
    }
    found.sort_by_key(|a| !a.is_ipv4());
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_box_is_its_bridge_by_name_or_address_and_nothing_else() {
        for host in ["startos.internal", "10.0.3.1"] {
            assert!(is_startos_host(host), "{host}");
        }
        for host in ["", "startos.internal.", "Startos.Internal", "x.startos.internal", "10.0.3.10", "127.0.0.1", "umbrel.local"] {
            assert!(!is_startos_host(host), "{host}");
        }
    }

    #[test]
    fn two_addresses_of_an_own_node_compare_by_box_and_port() {
        assert_eq!(own_node_addr("startos.internal:50011"), Some("10.0.3.1:50011".parse().unwrap()));
        assert_eq!(own_node_addr("10.0.3.1:50011"), Some("10.0.3.1:50011".parse().unwrap()));
        assert_eq!(own_node_addr("192.168.1.9:50001"), Some("192.168.1.9:50001".parse().unwrap()));
        for authority in ["umbrel.local:50001", "startos.internal", "10.0.3.1"] {
            assert_eq!(own_node_addr(authority), None, "{authority}");
        }
    }
}

#[cfg(not(test))]
fn lookup(port: u16) -> std::io::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    Ok((STARTOS_HOST, port).to_socket_addrs()?.collect())
}

#[cfg(test)]
use fake_dns::lookup;

/// The resolver of this crate's unit tests: no test asks a real one for the name.
#[cfg(test)]
pub(crate) mod fake_dns {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::net::{IpAddr, SocketAddr};

    thread_local!(static ANSWERS: RefCell<VecDeque<Vec<IpAddr>>> = const { RefCell::new(VecDeque::new()) });

    /// The next lookups on this thread answer with these address lists, in order; then none.
    pub(crate) fn answers(lists: &[&[&str]]) {
        ANSWERS.with(|a| *a.borrow_mut() = lists.iter().map(|l| l.iter().map(|ip| ip.parse().unwrap()).collect()).collect());
    }

    /// How many of the answers are still unused.
    pub(crate) fn left() -> usize {
        ANSWERS.with(|a| a.borrow().len())
    }

    pub(super) fn lookup(port: u16) -> std::io::Result<Vec<SocketAddr>> {
        ANSWERS
            .with(|a| a.borrow_mut().pop_front())
            .map(|ips| ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect())
            .ok_or_else(|| std::io::Error::other("no such host"))
    }
}
