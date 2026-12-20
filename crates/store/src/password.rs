//! Passwords at rest.
//!
//! Passwords that people choose are hashed with Argon2id, which is slow on purpose. Secrets this crate makes
//! up itself are 120 random bits. Nobody can guess or precompute those, so a fast hash without a salt is
//! enough: logging in costs next to nothing, and a token can be looked up by its hash.

use std::fmt;

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use sha2::{Digest, Sha256};

/// A password or token as it is stored. It cannot be turned back.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Secret(String);

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(hidden)")
    }
}

const FAST: &str = "$r5$";
const SLOW: &str = "$argon2id$";

impl Secret {
    /// Hashes a password someone chose. Takes some hundredths of a second.
    ///
    /// # Errors
    /// If the system has no random numbers to give.
    pub fn from_password(password: &str) -> Result<Self, String> {
        let hash = Argon2::default().hash_password(password.as_bytes()).map_err(|e| e.to_string())?;
        Ok(Self(hash.to_string()))
    }

    /// Makes up a secret. Returns it, to be shown once, and what to store.
    ///
    /// # Errors
    /// If the system has no random numbers to give.
    pub fn random() -> Result<(String, Self), String> {
        // 24 letters of 5 bits each, without those that look alike.
        const LETTERS: &[u8; 32] = b"abcdefghijkmnopqrstuvwxyz2345678";
        let mut bytes = [0; 24];
        getrandom::fill(&mut bytes).map_err(|e| e.to_string())?;
        let secret: String = bytes.iter().map(|byte| char::from(LETTERS[usize::from(byte % 32)])).collect();
        let stored = Self::of_random(secret.as_bytes());
        Ok((secret, stored))
    }

    /// The stored form of a random secret.
    pub(crate) fn of_random(secret: &[u8]) -> Self {
        let hash = Sha256::new().chain_update("rocks5 secret ").chain_update(secret).finalize();
        Self(hash.iter().fold(FAST.to_owned(), |out, byte| out + &format!("{byte:02x}")))
    }

    /// Reads a stored secret.
    #[must_use]
    pub fn from_stored(text: &str) -> Option<Self> {
        let good = match text.strip_prefix(FAST) {
            Some(hash) => hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            None => text.starts_with(SLOW) && PasswordHash::new(text).is_ok(),
        };
        good.then(|| Self(text.to_owned()))
    }

    /// The text to store.
    #[must_use]
    pub fn as_stored(&self) -> &str {
        &self.0
    }

    /// Whether checking takes long, on purpose.
    #[must_use]
    pub fn is_slow(&self) -> bool {
        self.0.starts_with(SLOW)
    }

    /// Whether this is the password.
    #[must_use]
    pub fn matches(&self, password: &[u8]) -> bool {
        if self.is_slow() {
            return PasswordHash::new(&self.0)
                .is_ok_and(|hash| Argon2::default().verify_password(password, &hash).is_ok());
        }
        // Compare everything, so that the time does not tell how much of it was right.
        let got = Self::of_random(password);
        got.0.len() == self.0.len()
            && got.0.bytes().zip(self.0.bytes()).fold(0, |all, (a, b)| all | (a ^ b)) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_kinds() {
        let (password, random) = Secret::random().unwrap();
        assert_eq!(password.len(), 24);
        let chosen = Secret::from_password("correct horse").unwrap();
        assert!(chosen.is_slow() && !random.is_slow());
        for (secret, right) in [(random, password.as_str()), (chosen, "correct horse")] {
            let stored = Secret::from_stored(secret.as_stored()).unwrap();
            assert!(stored.matches(right.as_bytes()));
            for wrong in ["", "x", &right[1..], &format!("{right} ")] {
                assert!(!stored.matches(wrong.as_bytes()), "{wrong}");
            }
            assert!(!secret.as_stored().contains(right) && !format!("{secret:?}").contains('$'));
        }
        assert_ne!(Secret::random().unwrap().0, Secret::random().unwrap().0);
        assert_ne!(Secret::from_password("x").unwrap(), Secret::from_password("x").unwrap());
        for bad in [
            "",
            "plain",
            "$r5$",
            "$r5$abc",
            "$argon2id$v=19$broken",
            "$argon2i$v=19$m=8,t=1,p=1$c2FsdA$aGFzaA",
        ] {
            assert_eq!(Secret::from_stored(bad), None, "{bad}");
        }
    }
}
