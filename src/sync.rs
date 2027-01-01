use std::collections::HashMap;
use std::io::{self, Write};
use std::net::{Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;

use hickory_proto::op::MessageFinalizer;

use crate::diff;
use crate::display;
use crate::dns::record::{Change, ZoneDefinition};
use crate::dns::{axfr, tsig, update};
use crate::error::{Error, Result};
use crate::keystore;

/// Result of synchronizing a single zone.
struct ZoneSyncResult {
    zone: ZoneDefinition,
    changes: Vec<Change>,
    /// The changes as the updates that make them, one after the other
    updates: Vec<Vec<Change>>,
}

/// Run the full sync pipeline: evaluate scripts, AXFR, diff, display, optionally apply.
/// Returns true if there were changes (for exit code in dry-run mode).
pub async fn run(
    files: &[impl AsRef<Path>],
    dry_run: bool,
    no_confirm: bool,
    zone_filter: &[String],
    use_color: bool,
) -> Result<bool> {
    // 1. Evaluate all zone files
    let mut all_zones = Vec::new();
    for file in files {
        let file = file.as_ref();
        tracing::info!("evaluating {}", file.display());
        let zones = crate::script::evaluate_file(file)?;
        all_zones.extend(zones);
    }

    // Apply zone filter if specified
    if !zone_filter.is_empty() {
        all_zones.retain(|z| {
            zone_filter
                .iter()
                .any(|f| z.domain.eq_ignore_ascii_case(f) || z.label().eq_ignore_ascii_case(f))
        });
        if all_zones.is_empty() {
            return Err(Error::Config("no zones matched the --zone filter".into()));
        }
    }

    // 2. Load TSIG keys (deduplicated by key name)
    let mut pw_cache = keystore::PasswordCache::new();
    let mut signers: HashMap<String, Arc<dyn MessageFinalizer>> = HashMap::new();
    for zone in &all_zones {
        if !signers.contains_key(&zone.key_name) {
            tracing::debug!("loading TSIG key '{}'", zone.key_name);
            let key = keystore::load_key(&zone.key_name, &mut pw_cache)?;
            let signer = tsig::create_signer(&key)?;
            signers.insert(zone.key_name.clone(), signer);
        }
    }

    // 3. For each zone: AXFR, diff, plan the updates, collect results
    let mut results = Vec::new();
    for zone in all_zones {
        let server_addr = resolve_server(&zone.server)?;
        let signer = &*signers[&zone.key_name];

        tracing::info!("fetching zone {} from {}", zone.label(), zone.server);
        let current_records = axfr::fetch_zone(server_addr, &zone, signer).await?;

        tracing::debug!(
            "zone {} has {} current records, {} desired records",
            zone.label(),
            current_records.len(),
            zone.records.len()
        );

        let changes = diff::compute_changes(&zone.records, &current_records, &zone.keeps);
        let updates = update::plan_updates(&zone, &current_records, &changes, signer)?;

        results.push(ZoneSyncResult {
            zone,
            changes,
            updates,
        });
    }

    // 4. Display changes
    let mut total_additions = 0;
    let mut total_deletions = 0;

    for result in &results {
        if result.changes.is_empty() {
            continue;
        }
        display::print_zone_changes(&result.zone, &result.changes, use_color)?;
        for change in &result.changes {
            if change.is_add() {
                total_additions += 1;
            } else {
                total_deletions += 1;
            }
        }
    }

    display::print_summary(total_additions, total_deletions, use_color)?;

    display::print_split_zones(
        results
            .iter()
            .map(|result| (&result.zone, result.updates.len())),
    )?;

    let has_changes = total_additions > 0 || total_deletions > 0;

    if !has_changes || dry_run {
        return Ok(has_changes);
    }

    // 5. Confirm and apply
    if !no_confirm {
        eprint!("\nApply changes? [y/N] ");
        io::stderr().flush()?;

        let mut input = String::new();
        let answered = io::stdin().read_line(&mut input)? > 0;
        if !input.trim().eq_ignore_ascii_case("y") {
            eprintln!("Aborted. Nothing was applied.");
            if !answered {
                eprintln!(
                    "The input ended without an answer; --no-confirm applies without asking."
                );
            }
            return Ok(has_changes);
        }
    }

    for result in &results {
        if result.changes.is_empty() {
            continue;
        }

        let server_addr = resolve_server(&result.zone.server)?;
        let signer = &*signers[&result.zone.key_name];

        update::apply_updates(server_addr, &result.zone, &result.updates, signer).await?;
    }

    eprintln!("Done.");
    Ok(has_changes)
}

/// Validate zone files without connecting to DNS.
pub fn check(files: &[impl AsRef<Path>]) -> Result<()> {
    for file in files {
        let file = file.as_ref();
        let zones = crate::script::evaluate_file(file)?;
        eprintln!("{}: {}", file.display(), counted(zones.len(), "zone"));
        for zone in &zones {
            eprintln!(
                "  {} ({}, {}, {})",
                zone.label(),
                zone.key_name,
                counted(zone.records.len(), "record"),
                counted(zone.keeps.len(), "keep rule")
            );
        }
    }
    Ok(())
}

/// A count with its noun, which takes an `s` unless there is one.
fn counted(count: usize, noun: &str) -> String {
    format!("{count} {noun}{}", if count == 1 { "" } else { "s" })
}

/// Resolve a server address string to a SocketAddr (defaulting to port 53).
fn resolve_server(server: &str) -> Result<SocketAddr> {
    let addr_str = if server.contains(':') {
        server.to_string()
    } else {
        format!("{server}:53")
    };

    addr_str
        .to_socket_addrs()
        .map_err(|e| {
            let problem = ipv6_hint(server).unwrap_or_else(|| e.to_string());
            Error::Dns(format!(
                "failed to resolve DNS server '{server}': {problem}"
            ))
        })?
        .next()
        .ok_or_else(|| Error::Dns(format!("DNS server '{server}' resolved to no addresses")))
}

/// How to write a server that is an IPv6 address, bare or in brackets, without a
/// port.
fn ipv6_hint(server: &str) -> Option<String> {
    let in_brackets = server.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
    let address = in_brackets.unwrap_or(server);
    address.parse::<Ipv6Addr>().ok()?;
    Some(format!(
        "write an IPv6 address in brackets and with its port, as in '[{address}]:53'"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn says_how_to_write_an_ipv6_address_that_does_not_resolve() {
        // None of these is looked up, as what follows the last colon is no port.
        for (server, written) in [
            ("2001:db8::", "[2001:db8::]:53"),
            ("2001:DB8::c0de", "[2001:DB8::c0de]:53"),
            ("[::1]", "[::1]:53"),
            ("[2001:db8::53]", "[2001:db8::53]:53"),
        ] {
            assert_eq!(
                resolve_server(server).unwrap_err().to_string(),
                format!(
                    "DNS error: failed to resolve DNS server '{server}': write an IPv6 address in \
                     brackets and with its port, as in '{written}'"
                )
            );
        }
        assert_eq!(
            ipv6_hint("2001:db8::53").unwrap(),
            "write an IPv6 address in brackets and with its port, as in '[2001:db8::53]:53'"
        );
    }

    #[test]
    fn keeps_the_reason_for_a_server_that_is_no_ipv6_address() {
        for server in ["192.0.2.53:dns", "[2001:db8::53]:70000"] {
            let error = resolve_server(server).unwrap_err().to_string();
            assert!(error.ends_with("': invalid port value"), "{error}");
        }
        for server in ["ns1.example.com", "192.0.2.53", "[2001:db8::53", "[]", ""] {
            assert_eq!(ipv6_hint(server), None, "{server}");
        }
    }

    #[test]
    fn resolves_an_ipv6_address_with_a_port_with_and_without_brackets() {
        for server in ["::1:5399", "[::1]:5399"] {
            let address = resolve_server(server).unwrap();
            assert_eq!(address, "[::1]:5399".parse().unwrap(), "{server}");
        }
    }
}
