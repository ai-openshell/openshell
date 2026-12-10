// SPDX-License-Identifier: Apache-2.0

//! Node-local guest addressing.
//!
//! Every sandbox instance gets one TAP device configured as a point-to-point
//! `/30` carved from the node's guest pool: the host end is the first usable
//! address and the guest the second. There is no bridge, so guests have no
//! layer-2 path to each other; any guest-to-guest packet must be routed by the
//! host, where the fence drops it.

use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

/// Prefix length of one guest link.
pub const GUEST_LINK_PREFIX: u8 = 30;
const GUEST_LINK_SIZE: u32 = 4;

/// A node's guest address pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestPool {
    base: Ipv4Addr,
    prefix: u8,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PoolError {
    #[error("guest pool must be an IPv4 CIDR such as 10.239.0.0/20")]
    Syntax,
    #[error("guest pool prefix must be between /8 and /29")]
    Prefix,
    #[error("guest pool base address is not aligned to its prefix")]
    Alignment,
    #[error("guest pool slot {0} is outside the pool")]
    Slot(u32),
}

impl GuestPool {
    pub fn parse(cidr: &str) -> Result<Self, PoolError> {
        let (base, prefix) = cidr.split_once('/').ok_or(PoolError::Syntax)?;
        let base: Ipv4Addr = base.parse().map_err(|_| PoolError::Syntax)?;
        let prefix: u8 = prefix.parse().map_err(|_| PoolError::Syntax)?;
        if !(8..=29).contains(&prefix) {
            return Err(PoolError::Prefix);
        }
        let mask = u32::MAX << (32 - u32::from(prefix));
        if u32::from(base) & !mask != 0 {
            return Err(PoolError::Alignment);
        }
        Ok(Self { base, prefix })
    }

    /// Number of guest links the pool holds.
    #[must_use]
    pub fn slots(&self) -> u32 {
        (1_u32 << (32 - u32::from(self.prefix))) / GUEST_LINK_SIZE
    }

    #[must_use]
    pub fn cidr(&self) -> String {
        format!("{}/{}", self.base, self.prefix)
    }

    /// The link of `slot` for `instance_id`.
    pub fn link(&self, slot: u32, instance_id: &str) -> Result<GuestLink, PoolError> {
        if slot >= self.slots() {
            return Err(PoolError::Slot(slot));
        }
        let network = u32::from(self.base) + slot * GUEST_LINK_SIZE;
        let host = Ipv4Addr::from(network + 1);
        let guest = Ipv4Addr::from(network + 2);
        let octets = guest.octets();
        Ok(GuestLink {
            slot,
            tap_device: crate::ids::tap_name(instance_id),
            host_ipv4: host,
            guest_ipv4: guest,
            prefix_len: GUEST_LINK_PREFIX,
            // Locally administered unicast; unique per node because the
            // guest address is.
            guest_mac: format!(
                "02:6f:{:02x}:{:02x}:{:02x}:{:02x}",
                octets[0], octets[1], octets[2], octets[3]
            ),
        })
    }
}

/// One instance's point-to-point link.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestLink {
    pub slot: u32,
    pub tap_device: String,
    pub host_ipv4: Ipv4Addr,
    pub guest_ipv4: Ipv4Addr,
    pub prefix_len: u8,
    pub guest_mac: String,
}

impl GuestLink {
    /// Kernel command-line argument configuring the guest's `eth0` with this
    /// link and the host end as its default gateway.
    #[must_use]
    pub fn kernel_ip_argument(&self) -> String {
        let mask = Ipv4Addr::from(u32::MAX << (32 - u32::from(self.prefix_len)));
        format!(
            "ip={}::{}:{}::eth0:off",
            self.guest_ipv4, self.host_ipv4, mask
        )
    }

    /// Host-side address with prefix, as `ip addr add` takes it.
    #[must_use]
    pub fn host_cidr(&self) -> String {
        format!("{}/{}", self.host_ipv4, self.prefix_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pools_carve_disjoint_point_to_point_links() {
        let pool = GuestPool::parse("10.239.0.0/22").unwrap();
        assert_eq!(pool.slots(), 256);
        let first = pool.link(0, "0123456789").unwrap();
        assert_eq!(first.host_ipv4, Ipv4Addr::new(10, 239, 0, 1));
        assert_eq!(first.guest_ipv4, Ipv4Addr::new(10, 239, 0, 2));
        assert_eq!(first.guest_mac, "02:6f:0a:ef:00:02");
        assert_eq!(first.tap_device, "osnd0123456789");
        let last = pool.link(255, "abcdefabcd").unwrap();
        assert_eq!(last.guest_ipv4, Ipv4Addr::new(10, 239, 3, 254));
        assert_eq!(
            pool.link(256, "abcdefabcd").unwrap_err(),
            PoolError::Slot(256)
        );
        assert_eq!(
            first.kernel_ip_argument(),
            "ip=10.239.0.2::10.239.0.1:255.255.255.252::eth0:off"
        );
        assert_eq!(first.host_cidr(), "10.239.0.1/30");
    }

    #[test]
    fn malformed_pools_are_refused() {
        assert_eq!(GuestPool::parse("10.0.0.0").unwrap_err(), PoolError::Syntax);
        assert_eq!(
            GuestPool::parse("10.0.0.0/30").unwrap_err(),
            PoolError::Prefix
        );
        assert_eq!(
            GuestPool::parse("10.0.0.4/24").unwrap_err(),
            PoolError::Alignment
        );
    }
}
