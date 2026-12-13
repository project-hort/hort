//! A version-number component of any width — the numeric item every
//! version ordering in this crate compares.
//!
//! None of the three published rules bounds a numeric component: SemVer's
//! major, minor, patch and numeric pre-release identifiers, PEP 440's
//! epoch, release, pre/post/dev and numeric local segments, and Maven's
//! `IntItem`/`LongItem`/`BigIntegerItem` tiers are all unbounded
//! non-negative integers. A fixed-width parse turns a valid version past
//! `u64::MAX` into an invalid one, so the comparators hold the digits
//! instead and compare magnitudes from them.

use std::cmp::Ordering;

/// A non-negative integer of any width, held as its ASCII decimal digits
/// with leading zeros stripped (zero is the single digit `0`).
///
/// Stripped, the longer digit string is the larger number and two of one
/// length compare digit by digit, so magnitude order is `(length, bytes)`
/// order with no bignum arithmetic.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Decimal(String);

impl Decimal {
    /// Zero.
    pub(crate) fn zero() -> Self {
        Self("0".to_string())
    }

    /// Read `digits` as a number, or `None` unless it is one or more ASCII
    /// digits. Leading zeros are accepted and dropped (`007` is `7`), as
    /// every rule this crate orders reads them.
    pub(crate) fn parse(digits: &str) -> Option<Self> {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Self::from_digit_run(digits))
    }

    /// Read a run the caller has already scanned as ASCII digits; an empty
    /// run reads as zero.
    pub(crate) fn from_digit_run(digits: &str) -> Self {
        let significant = digits.trim_start_matches('0');
        if significant.is_empty() {
            Self::zero()
        } else {
            Self(significant.to_string())
        }
    }

    /// Whether this is zero.
    pub(crate) fn is_zero(&self) -> bool {
        self.0 == "0"
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .len()
            .cmp(&other.0.len())
            .then_with(|| self.0.cmp(&other.0))
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec(s: &str) -> Decimal {
        Decimal::parse(s).unwrap_or_else(|| panic!("{s:?} is a decimal"))
    }

    #[test]
    fn magnitude_not_lexical() {
        assert!(dec("9") < dec("10"));
        assert!(dec("10") > dec("9"));
        assert!(dec("19") < dec("20"));
        assert_eq!(dec("42").cmp(&dec("42")), Ordering::Equal);
    }

    #[test]
    fn past_u64_max() {
        // u64::MAX is 18446744073709551615.
        assert!(dec("18446744073709551615") < dec("18446744073709551616"));
        assert!(dec("99999999999999999999999") > dec("18446744073709551616"));
    }

    #[test]
    fn leading_zeros_are_insignificant() {
        assert_eq!(dec("007"), dec("7"));
        assert_eq!(dec("000"), Decimal::zero());
        assert!(dec("0009") < dec("10"));
    }

    #[test]
    fn only_ascii_digit_runs_parse() {
        assert_eq!(Decimal::parse(""), None);
        assert_eq!(Decimal::parse("1a"), None);
        assert_eq!(Decimal::parse("+1"), None);
        assert_eq!(Decimal::parse("\u{661}"), None, "ARABIC-INDIC DIGIT ONE");
    }

    #[test]
    fn zero_is_zero_whatever_its_spelling() {
        assert!(Decimal::zero().is_zero());
        assert!(dec("00").is_zero());
        assert!(Decimal::from_digit_run("").is_zero());
        assert!(!dec("10").is_zero());
    }

    #[test]
    fn partial_ord_is_the_total_order() {
        assert_eq!(dec("2").partial_cmp(&dec("10")), Some(Ordering::Less));
    }
}
