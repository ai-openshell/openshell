// SPDX-License-Identifier: Apache-2.0

//! Kubernetes-style resource quantities used by the compute driver protocol.

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid resource quantity {0:?}")]
pub struct QuantityError(pub String);

/// Parse a CPU quantity ("500m", "2", "1.5") into millicores.
pub fn parse_cpu_millis(quantity: &str) -> Result<u64, QuantityError> {
    let quantity = quantity.trim();
    let error = || QuantityError(quantity.to_string());
    if let Some(millis) = quantity.strip_suffix('m') {
        return millis.parse::<u64>().map_err(|_| error());
    }
    let (whole, fraction) = quantity.split_once('.').unwrap_or((quantity, ""));
    if whole.is_empty() && fraction.is_empty() {
        return Err(error());
    }
    let whole = if whole.is_empty() {
        0
    } else {
        whole.parse::<u64>().map_err(|_| error())?
    };
    if fraction.len() > 3 || !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(error());
    }
    let fraction_millis = if fraction.is_empty() {
        0
    } else {
        format!("{fraction:0<3}")
            .parse::<u64>()
            .map_err(|_| error())?
    };
    whole
        .checked_mul(1000)
        .and_then(|millis| millis.checked_add(fraction_millis))
        .ok_or_else(error)
}

/// Parse a memory quantity ("256Mi", "4Gi", "1G", "1048576") into bytes.
pub fn parse_memory_bytes(quantity: &str) -> Result<u64, QuantityError> {
    let quantity = quantity.trim();
    let error = || QuantityError(quantity.to_string());
    let split = quantity
        .find(|character: char| !character.is_ascii_digit())
        .unwrap_or(quantity.len());
    let (number, suffix) = quantity.split_at(split);
    let number = number.parse::<u64>().map_err(|_| error())?;
    let multiplier: u64 = match suffix {
        "" => 1,
        "k" => 1000,
        "M" => 1000_u64.pow(2),
        "G" => 1000_u64.pow(3),
        "T" => 1000_u64.pow(4),
        "Ki" => 1 << 10,
        "Mi" => 1 << 20,
        "Gi" => 1 << 30,
        "Ti" => 1 << 40,
        _ => return Err(error()),
    };
    number.checked_mul(multiplier).ok_or_else(error)
}

/// Memory in whole MiB, rounded up.
pub fn parse_memory_mib(quantity: &str) -> Result<u64, QuantityError> {
    Ok(parse_memory_bytes(quantity)?.div_ceil(1 << 20))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_quantities() {
        assert_eq!(parse_cpu_millis("500m"), Ok(500));
        assert_eq!(parse_cpu_millis("2"), Ok(2000));
        assert_eq!(parse_cpu_millis("1.5"), Ok(1500));
        assert_eq!(parse_cpu_millis(".25"), Ok(250));
        assert!(parse_cpu_millis("1.2345").is_err());
        assert!(parse_cpu_millis("two").is_err());
        assert!(parse_cpu_millis("").is_err());
    }

    #[test]
    fn memory_quantities() {
        assert_eq!(parse_memory_mib("256Mi"), Ok(256));
        assert_eq!(parse_memory_mib("4Gi"), Ok(4096));
        assert_eq!(parse_memory_mib("1G"), Ok(954));
        assert_eq!(parse_memory_bytes("1048576"), Ok(1 << 20));
        assert!(parse_memory_bytes("1Xi").is_err());
        assert!(parse_memory_bytes("Mi").is_err());
    }
}
