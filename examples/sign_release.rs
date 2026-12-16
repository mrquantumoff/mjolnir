//! Makes and uses the ML-DSA-65 key that signs releases beside the P-256
//! one. See docs/RELEASING.md.
//!
//! keygen <seed file>   writes a new private key, as base64 of its 32-byte
//!                      FIPS 204 seed, and prints the public key in the
//!                      form of `RELEASE_KEY_ML_DSA`
//! sign <file>          signs <file> into <file>.mldsa.sig with the seed in
//!                      $RELEASE_SIGNING_KEY_ML_DSA, and refuses unless the
//!                      key is the one `RELEASE_KEY_ML_DSA` names

use std::fs::{self, OpenOptions};
use std::io::Write;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use mjolnir::update::{RELEASE_KEY_ML_DSA, check_ml_dsa_signature, parse_ml_dsa_key};
use ml_dsa::pkcs8::EncodePublicKey;
use ml_dsa::{B32, Keypair, MlDsa65, SignatureEncoding, Signer, SigningKey};
use zeroize::Zeroizing;

fn public_key(key: &SigningKey<MlDsa65>) -> Result<String> {
    let der = key.verifying_key().to_public_key_der()?;
    Ok(B64.encode(der.as_bytes()))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keygen", path] => {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *seed).map_err(|e| anyhow::anyhow!("{e}"))?;
            let key = SigningKey::<MlDsa65>::from_seed(&B32::from(*seed));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            let mut file = opts
                .open(path)
                .with_context(|| format!("cannot create {path}"))?;
            writeln!(file, "{}", B64.encode(*seed))?;
            println!("{}", public_key(&key)?);
        }
        ["sign", path] => {
            let text = Zeroizing::new(
                std::env::var("RELEASE_SIGNING_KEY_ML_DSA")
                    .context("RELEASE_SIGNING_KEY_ML_DSA is not set")?,
            );
            let seed = Zeroizing::new(B64.decode(text.trim())?);
            let seed = B32::try_from(&seed[..]).context("the seed is not 32 bytes")?;
            let key = SigningKey::<MlDsa65>::from_seed(&seed);
            ensure!(
                public_key(&key)? == RELEASE_KEY_ML_DSA,
                "RELEASE_SIGNING_KEY_ML_DSA is not the private key of RELEASE_KEY_ML_DSA"
            );
            let data = fs::read(path).with_context(|| format!("cannot read {path}"))?;
            let signature = key.try_sign(&data)?.to_bytes();
            check_ml_dsa_signature(&parse_ml_dsa_key(RELEASE_KEY_ML_DSA)?, &data, &signature)?;
            fs::write(format!("{path}.mldsa.sig"), signature)?;
        }
        _ => bail!("usage: sign_release keygen <seed file> | sign <file>"),
    }
    Ok(())
}
