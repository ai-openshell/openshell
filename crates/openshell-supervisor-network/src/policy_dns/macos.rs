// SPDX-License-Identifier: Apache-2.0

//! Native host resolution; mDNSResponder owns routing, including CNAME follow-ups.

use super::name::NormalizedName;
use super::resolver::{
    AddressFamily, AnswerChain, DEFAULT_EXCHANGE_TIMEOUT, MAX_DNS_MESSAGE_BYTES, ResolveError,
    TrustedAnswer, parse_answer_records,
};
use hickory_proto::rr::{Name, RData, Record, RecordType, rdata::CNAME};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use openshell_core::net::dns_sd;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};

pub(super) async fn resolve(
    name: &NormalizedName,
    family: AddressFamily,
) -> Result<TrustedAnswer, ResolveError> {
    tokio::time::timeout(
        DEFAULT_EXCHANGE_TIMEOUT,
        lookup(name.as_absolute_name(), family),
    )
    .await
    .map_err(|_| ResolveError::Timeout)?
}

async fn lookup(name: Name, family: AddressFamily) -> Result<TrustedAnswer, ResolveError> {
    let mut query = dns_sd::Query::start(
        &presentation_name(&name),
        family.record_type().into(),
        MAX_DNS_MESSAGE_BYTES,
    )
    .await
    .map_err(resolve_error)?;
    let mut records = Vec::new();
    loop {
        let batch = query.next_batch().await.map_err(resolve_error)?;
        if let Some(answer) = apply_batch(&mut records, batch, &name, family)? {
            return Ok(answer);
        }
    }
}

fn apply_batch(
    records: &mut Vec<(u32, Record)>,
    changes: Vec<dns_sd::Record>,
    name: &Name,
    family: AddressFamily,
) -> Result<Option<TrustedAnswer>, ResolveError> {
    for change in changes {
        update_records(records, &change)?;
        if !change.more_coming {
            let parsed = parse_answer_records(records.iter().map(|(_, rr)| rr), family);
            if let Some(answer) = AnswerChain::new(name.clone()).consume(&parsed)? {
                return Ok(Some(answer));
            }
        }
    }
    // A batch can end after just an intermediate CNAME. Wait for the
    // system's terminal result on this same operation.
    Ok(None)
}

fn update_records(
    records: &mut Vec<(u32, Record)>,
    change: &dns_sd::Record,
) -> Result<(), ResolveError> {
    let owner = wire_name(&change.owner)?;
    let data = match RecordType::from(change.rrtype) {
        RecordType::CNAME => RData::CNAME(CNAME(wire_name(&change.data)?)),
        RecordType::A => {
            let octets: [u8; 4] = change
                .data
                .as_slice()
                .try_into()
                .map_err(|_| ResolveError::Malformed)?;
            RData::A(Ipv4Addr::from(octets).into())
        }
        RecordType::AAAA => {
            let octets: [u8; 16] = change
                .data
                .as_slice()
                .try_into()
                .map_err(|_| ResolveError::Malformed)?;
            RData::AAAA(Ipv6Addr::from(octets).into())
        }
        _ => return Err(ResolveError::Malformed),
    };
    let existing = records.iter().position(|(interface, rr)| {
        *interface == change.interface && rr.name == owner && rr.data == data
    });
    if change.added {
        if let Some(index) = existing {
            records[index].1.ttl = change.ttl;
        } else {
            records.push((
                change.interface,
                Record::from_rdata(owner, change.ttl, data),
            ));
        }
    } else if let Some(index) = existing {
        records.remove(index);
    }
    Ok(())
}

fn wire_name(bytes: &[u8]) -> Result<Name, ResolveError> {
    let mut decoder = BinDecoder::new(bytes);
    let name = Name::read(&mut decoder).map_err(|_| ResolveError::Malformed)?;
    if !decoder.is_empty() {
        return Err(ResolveError::Malformed);
    }
    Ok(name)
}

// DNS-SD uses decimal escapes; Hickory's presentation format uses octal.
// Render from DNS labels, so both libraries refer to exactly the same name.
fn presentation_name(name: &Name) -> String {
    let mut text = String::new();
    for label in name {
        for &byte in label {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
                text.push(char::from(byte));
            } else {
                write!(text, "\\{byte:03}").expect("string writes cannot fail");
            }
        }
        text.push('.');
    }
    text
}

fn resolve_error(error: dns_sd::Error) -> ResolveError {
    match error {
        // Apple FB25896074: an ambiguous negative is not evidence that the name doesn't exist.
        dns_sd::Error::NoRecord => ResolveError::NoData,
        dns_sd::Error::NoName => ResolveError::NxDomain,
        dns_sd::Error::Timeout => ResolveError::Timeout,
        dns_sd::Error::Malformed => ResolveError::Malformed,
        dns_sd::Error::Oversized => ResolveError::Oversized,
        dns_sd::Error::Io(error) => ResolveError::Io(error),
        dns_sd::Error::Service(_) => ResolveError::Io(std::io::Error::other(error)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::serialize::binary::BinEncodable as _;
    use std::time::Duration;

    fn change(owner: &Name, rrtype: RecordType, data: Vec<u8>, ttl: u32) -> dns_sd::Record {
        dns_sd::Record {
            owner: owner.to_bytes().unwrap(),
            rrtype: rrtype.into(),
            data,
            ttl,
            interface: 1,
            added: true,
            more_coming: false,
        }
    }

    #[test]
    fn native_selection_and_negative_statuses() {
        use super::super::resolver::RuntimeResolver;
        assert!(matches!(
            RuntimeResolver::from_setting(None).unwrap(),
            RuntimeResolver::MacOs
        ));
        assert!(matches!(
            RuntimeResolver::from_setting(Some("192.0.2.1:5353".into())).unwrap(),
            RuntimeResolver::Socket(_)
        ));
        assert!(RuntimeResolver::from_setting(Some("".into())).is_err());
        assert!(matches!(
            resolve_error(dns_sd::Error::NoRecord),
            ResolveError::NoData
        ));
        assert!(matches!(
            resolve_error(dns_sd::Error::NoName),
            ResolveError::NxDomain
        ));
        assert!(matches!(
            resolve_error(dns_sd::Error::Timeout),
            ResolveError::Timeout
        ));
    }

    #[test]
    fn absolute_names_preserve_label_octets() {
        let name = Name::from_labels([b"a.b".as_slice(), b"x\\y", b"test"]).unwrap();
        assert_eq!(presentation_name(&name), r"a\046b.x\092y.test.");
    }

    #[test]
    fn alias_and_addresses_in_separate_batches_respect_family_order_removal_and_ttl() {
        let owner = Name::from_ascii("alias.scoped.test.").unwrap();
        let target = Name::from_ascii("target.other.test.").unwrap();
        let mut records = vec![];
        let family = AddressFamily::Ipv4;
        assert!(
            apply_batch(
                &mut records,
                vec![
                    change(&target, RecordType::AAAA, vec![0; 16], 1),
                    change(&owner, RecordType::CNAME, target.to_bytes().unwrap(), 3),
                ],
                &owner,
                family
            )
            .unwrap()
            .is_none()
        );
        let mut changes: Vec<_> = (1..=20)
            .map(|n| {
                let mut rec = change(&target, RecordType::A, vec![192, 0, 2, n], 10);
                rec.more_coming = true;
                rec
            })
            .collect();
        let mut removed = change(&target, RecordType::A, vec![192, 0, 2, 1], 0);
        removed.added = false;
        changes.push(removed);
        let answer = apply_batch(&mut records, changes, &owner, family)
            .unwrap()
            .unwrap();
        assert_eq!(answer.ttl, Duration::from_secs(3));
        assert_eq!(
            answer.addresses,
            (2..=17)
                .map(|n| std::net::IpAddr::from([192, 0, 2, n]))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn alias_loop_and_malformed_rdata_fail_closed() {
        let owner = Name::from_ascii("alias.scoped.test.").unwrap();
        let looped = change(&owner, RecordType::CNAME, owner.to_bytes().unwrap(), 2);
        assert!(matches!(
            apply_batch(&mut vec![], vec![looped], &owner, AddressFamily::Ipv4),
            Err(ResolveError::CnameLimit)
        ));
        let malformed = change(&owner, RecordType::A, vec![1, 2, 3], 2);
        assert!(matches!(
            apply_batch(&mut vec![], vec![malformed], &owner, AddressFamily::Ipv4),
            Err(ResolveError::Malformed)
        ));
    }
}
