// SPDX-License-Identifier: Apache-2.0

//! Host kernel FIPS mode detection.
//!
//! This is independent of the crypto backend: a FIPS-aware deployment must
//! also verify that the Linux kernel's own FIPS module is enabled, since a
//! backend linked against a validated OpenSSL module still runs non-compliant
//! if the host itself is not in FIPS mode. See `CRYPTO.md`'s "OpenSSL and
//! FIPS follow-up" section for the surrounding deployment requirements this
//! does and does not satisfy.

const FIPS_ENABLED_PATH: &str = "/proc/sys/crypto/fips_enabled";

/// Reports whether the host kernel's FIPS module is enabled.
///
/// Reads `/proc/sys/crypto/fips_enabled`. Returns `false` when the file is
/// missing, unreadable, or does not read exactly `1` after trimming
/// whitespace: an unreadable or absent file is not evidence of FIPS mode, so
/// every failure case reads the same as an explicit `0` rather than being
/// treated as "not applicable" and skipped.
#[must_use]
pub fn kernel_fips_enabled() -> bool {
    read_fips_enabled(FIPS_ENABLED_PATH)
}

fn read_fips_enabled(path: &str) -> bool {
    std::fs::read_to_string(path).is_ok_and(|contents| contents.trim() == "1")
}

#[cfg(test)]
mod tests {
    use super::read_fips_enabled;
    use std::io::Write;

    fn write_fixture(contents: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().expect("create temp fixture");
        write!(file, "{contents}").expect("write temp fixture");
        file
    }

    #[test]
    fn enabled_when_file_reads_one() {
        let file = write_fixture("1\n");
        assert!(read_fips_enabled(file.path().to_str().unwrap()));
    }

    #[test]
    fn disabled_when_file_reads_zero() {
        let file = write_fixture("0\n");
        assert!(!read_fips_enabled(file.path().to_str().unwrap()));
    }

    #[test]
    fn disabled_when_file_contents_are_unexpected() {
        let file = write_fixture("enabled");
        assert!(!read_fips_enabled(file.path().to_str().unwrap()));
    }

    #[test]
    fn disabled_when_file_is_missing() {
        assert!(!read_fips_enabled("/nonexistent/path/openshell-fips-test"));
    }
}
