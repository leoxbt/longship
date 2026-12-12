//! Dependency-free password-strength gate for vault creation. Not a full zxcvbn clone — a
//! small, auditable entropy estimate with a hard floor, tuned to reject the common ways people
//! pick weak passwords (short, single-class, predictable patterns, repeats, sequences).
//!
//! Design: estimate effective entropy in bits = length × per-char entropy for the character
//! classes used, then subtract penalties for predictable structure. Hard-minimum enforced by
//! [`enforce_strength`]. No external crates; this is deliberately conservative.

use crate::error::{ApiError, ApiResult};

/// Hard minimum effective-entropy (bits) for a vault password. ~72 bits ≈ a 12-char password
/// drawing on all four classes, or a longer passphrase. Below this we reject outright.
const MIN_ENTROPY_BITS: f64 = 72.0;
/// Absolute floor regardless of estimate — anything shorter is rejected even before scoring.
const MIN_LEN: usize = 10;

/// Estimate effective entropy (bits) for `pw`, with penalties for predictable structure.
/// Returns (score_bits, human_feedback). Pure + unit-testable.
pub fn estimate_bits(pw: &str) -> (f64, String) {
    let len = pw.chars().count();
    if len == 0 {
        return (0.0, "password is empty".into());
    }

    // Character classes present.
    let lower = pw.chars().any(|c| c.is_ascii_lowercase());
    let upper = pw.chars().any(|c| c.is_ascii_uppercase());
    let digit = pw.chars().any(|c| c.is_ascii_digit());
    let symbol = pw.chars().any(|c| !c.is_alphanumeric());
    let classes = [lower, upper, digit, symbol].iter().filter(|&&b| b).count();

    // Per-char entropy ~ log2(pool size). Pool = sum of class sizes in use.
    let pool: f64 = (if lower { 26 } else { 0 }
        + if upper { 26 } else { 0 }
        + if digit { 10 } else { 0 }
        + if symbol { 33 } else { 0 }) as f64;
    let per_char = if pool > 0.0 { pool.log2() } else { 0.0 };
    let mut bits = len as f64 * per_char;

    let mut notes: Vec<String> = Vec::new();

    // Penalty: single character class (e.g. all-lowercase passphrase is fine if LONG, but a
    // short single-class password is weak). We only penalize short single-class passwords.
    if classes == 1 && len < 16 {
        bits *= 0.6;
        notes.push("only one character type".into());
    }
    // Penalty: repeated characters (aaaa, 1111).
    let max_run = longest_identical_run(pw);
    if max_run >= 3 {
        bits -= (max_run as f64) * 2.0;
        notes.push("repeated characters".into());
    }
    // Penalty: sequential runs (abc, 1234, qwer).
    if has_sequence(pw) {
        bits -= 12.0;
        notes.push("sequential characters (abc/123)".into());
    }
    // Penalty: contains a common password word.
    if contains_common_word(pw) {
        bits -= 20.0;
        notes.push("contains a common password word".into());
    }
    // Bonus: long passphrases are strong even with simple classes.
    if len >= 16 && classes >= 2 {
        bits += 8.0;
    }

    if bits < 0.0 {
        bits = 0.0;
    }
    let feedback = if notes.is_empty() {
        "good".to_string()
    } else {
        notes.join(", ")
    };
    (bits, feedback)
}

/// Enforce the hard minimum. Returns a `400` with guidance when the password is too weak.
pub fn enforce_strength(pw: &str) -> ApiResult<()> {
    let len = pw.chars().count();
    if len < MIN_LEN {
        return Err(ApiError::bad_request(format!(
            "password too short ({len} chars) — need at least {MIN_LEN}. Use a passphrase of several words, or a long mixed password."
        )));
    }
    let (bits, feedback) = estimate_bits(pw);
    if bits < MIN_ENTROPY_BITS {
        return Err(ApiError::bad_request(format!(
            "password too weak (≈{bits:.0} bits; need ≥{MIN_ENTROPY_BITS:.0}). {feedback}. \
             A strong option: 4+ random words, or 14+ mixed characters."
        )));
    }
    Ok(())
}

/// Length of the longest run of the same character.
fn longest_identical_run(pw: &str) -> usize {
    let mut max = 1;
    let mut cur = 1;
    let chars: Vec<char> = pw.chars().collect();
    for i in 1..chars.len() {
        if chars[i] == chars[i - 1] {
            cur += 1;
            max = max.max(cur);
        } else {
            cur = 1;
        }
    }
    max
}

/// Detect an ascending/descending alphanumeric sequence of length ≥ 4 (abcd, 1234, zyx).
fn has_sequence(pw: &str) -> bool {
    let b: Vec<u32> = pw.chars().map(|c| c as u32).collect();
    let mut run = 1;
    for i in 1..b.len() {
        let d = b[i] as i64 - b[i - 1] as i64;
        if d == 1 || d == -1 {
            run += 1;
            if run >= 4 {
                return true;
            }
        } else {
            run = 1;
        }
    }
    false
}

/// Check for a handful of the most common password words (lowercased substring match).
fn contains_common_word(pw: &str) -> bool {
    let l = pw.to_lowercase();
    const COMMON: &[&str] = &[
        "password", "passw0rd", "p@ssw", "letmein", "qwerty", "welcome", "admin", "iloveyou",
        "dragon", "monkey", "shadow", "master", "sunshine", "princess", "football", "baseball",
        "superman", "batman", "trustno1", "123456", "bitcoin", "longship",
    ];
    COMMON.iter().any(|w| l.contains(w))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_and_short() {
        assert!(enforce_strength("").is_err());
        assert!(enforce_strength("Short1!").is_err()); // < MIN_LEN
    }

    #[test]
    fn rejects_common_and_sequential() {
        assert!(enforce_strength("password12345").is_err()); // common word
        assert!(enforce_strength("abcd1234!xyz").is_err() || estimate_bits("abcd1234!xyz").0 < MIN_ENTROPY_BITS);
    }

    #[test]
    fn accepts_strong_passphrase() {
        // 5 random-ish words, long, mixed — should clear the floor.
        assert!(enforce_strength("correct horse battery staple fjord").is_ok());
        // Long mixed single password.
        assert!(enforce_strength("X9!vQ2#mLz$8pWd&4rT").is_ok());
    }

    #[test]
    fn estimate_monotonic_sanity() {
        let (weak, _) = estimate_bits("abc123");
        let (strong, _) = estimate_bits("X9!vQ2#mLz$8pWd&4rT0kN");
        assert!(strong > weak);
    }
}
