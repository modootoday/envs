use crate::CryptoError;

/// Fills `dest` from the operating system CSPRNG. There is no userspace generator.
///
/// # Errors
/// When the operating system refuses.
pub fn fill(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|_| CryptoError::Random)
}

/// # Errors
/// When the operating system refuses.
pub fn bytes<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}
