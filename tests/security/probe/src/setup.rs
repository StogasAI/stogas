// Compile the actual private HPKE adapter into this analysis binary. Instrument
// its owned secrets here without exporting test hooks from the production crate.
include!("../../../../crates/core/src/kem.rs");

use super::{public, secret};
use hpke::rand_core::{TryCryptoRng, TryRng, utils};
use std::convert::Infallible;

struct Coins(u8);
impl TryRng for Coins {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        utils::next_word_via_fill(self)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        utils::next_word_via_fill(self)
    }
    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
        assert_eq!(output.len(), 80);
        output.fill(self.0);
        // The separate P-384 probe covers the scalar that follows ML-KEM's coins: the
        // adapter branches on whether those 48 bytes are below the curve's order.
        secret(&mut output[..32]);
        Ok(())
    }
}
impl TryCryptoRng for Coins {}

pub fn audit() {
    let mut private = PrivateKey::from_bytes(&[3; 32]).unwrap();
    let recipient = MlKem1024P384::sk_to_pk(&private);
    for byte in [1, 42, 127, 254] {
        let (mut shared, mut ciphertext) =
            MlKem1024P384::encap_with_rng(&recipient, None, &mut Coins(byte)).unwrap();
        public(&mut shared.0);
        public(&mut ciphertext.0);
        // Only private polynomials and the implicit-rejection secret are tainted;
        // the embedded public matrix seed/hash are deliberately left public.
        secret(&mut private.mlkem.0[..1536]);
        secret(&mut private.mlkem.0[3136..3168]);
        let mut actual = MlKem1024P384::decap(&private, None, &ciphertext).unwrap();
        public(&mut actual.0);
        assert_eq!(actual.0, shared.0);
        for index in [0, 31, 767, 1567] {
            let mut changed = ciphertext.clone();
            changed.0[index] ^= 1;
            let mut output = MlKem1024P384::decap(&private, None, &changed).unwrap();
            public(&mut output.0);
            assert_ne!(output.0, shared.0);
        }
        public(&mut private.mlkem.0[..3168]);
    }
}
