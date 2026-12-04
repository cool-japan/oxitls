#[cfg(feature = "alloc")]
use alloc::{boxed::Box, format, sync::Arc};
use core::marker::PhantomData;

use der::Decode;
use p256::elliptic_curve::{
    sec1::{ModulusSize, ValidatePublicKey},
    CurveArithmetic, FieldBytesSize, PrimeCurve, SecretKey,
};
use pastey::paste;
use pkcs8::AssociatedOid;
use pkcs8::DecodePrivateKey;
use pkcs8::ObjectIdentifier;
use pki_types::PrivateKeyDer;
use rustls::sign::SigningKey;
use rustls::{SignatureAlgorithm, SignatureScheme};

/// Decode a SEC1 `ECPrivateKey` (RFC 5915) into an ECDSA signing key for curve `C`.
///
/// The `parameters` field MUST be present and name curve `C`. This keeps the
/// behaviour of the previous RustCrypto generation, whose blanket
/// `DecodeEcPrivateKey` impl re-wrapped SEC1 keys as PKCS#8 and therefore
/// rejected keys without a named-curve OID.
fn signing_key_from_sec1_der<C>(der: &[u8]) -> Result<ecdsa::SigningKey<C>, der::Error>
where
    C: AssociatedOid + CurveArithmetic + PrimeCurve + ValidatePublicKey + ecdsa::EcdsaCurve,
    FieldBytesSize<C>: ModulusSize,
    ecdsa::SignatureSize<C>: ecdsa::elliptic_curve::array::ArraySize,
{
    let sec1_key = sec1::EcPrivateKey::from_der(der)?;
    let curve_oid: Option<ObjectIdentifier> = sec1_key
        .parameters
        .and_then(sec1::EcParameters::named_curve);
    if curve_oid != Some(C::OID) {
        return Err(der::Tag::ObjectIdentifier.value_error().into());
    }
    let secret_key = SecretKey::<C>::try_from(sec1_key)?;
    Ok(ecdsa::SigningKey::from(secret_key))
}

macro_rules! impl_ecdsa {
    ($name: ident, $scheme: expr, $signing_key: ty, $signature: ty, $curve: ty) => {
        paste! {
            #[derive(Debug)]
            pub struct [<EcdsaSigningKey $name>] {
                key:    Arc<$signing_key>,
                scheme: SignatureScheme,
            }

            impl TryFrom<&PrivateKeyDer<'_>> for [<EcdsaSigningKey $name>] {
                type Error = rustls::Error;

                fn try_from(value: &PrivateKeyDer<'_>) -> Result<Self, Self::Error> {
                    let pkey = match value {
                        PrivateKeyDer::Pkcs8(der) => {
                            $signing_key::from_pkcs8_der(der.secret_pkcs8_der()).map_err(|e| format!("failed to decrypt private key: {e}"))
                        },
                        PrivateKeyDer::Sec1(sec1) => {
                            signing_key_from_sec1_der::<$curve>(sec1.secret_sec1_der()).map_err(|e| format!("failed to decrypt private key: {e}"))
                        },
                        PrivateKeyDer::Pkcs1(_) => Err(format!("ECDSA does not support PKCS#1 key")),
                        _ => Err("not supported".into()),
                    };
                    pkey.map(|kp| {
                        Self {
                            key:    Arc::new(kp),
                            scheme: $scheme,
                        }
                    }).map_err(rustls::Error::General)
                }
            }

            impl SigningKey for [<EcdsaSigningKey $name>] {
                fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn rustls::sign::Signer>> {
                    if offered.contains(&self.scheme) {
                        Some(Box::new(super::GenericRandomizedSigner::<$signature, _> {
                            _marker: PhantomData,
                            key:     self.key.clone(),
                            scheme:  self.scheme,
                        }))
                    } else {
                        None
                    }
                }

                fn algorithm(&self) -> SignatureAlgorithm {
                    SignatureAlgorithm::ECDSA
                }
            }
        }
    };
}

impl_ecdsa! {P256, SignatureScheme::ECDSA_NISTP256_SHA256, p256::ecdsa::SigningKey, p256::ecdsa::DerSignature, p256::NistP256}
impl_ecdsa! {P384, SignatureScheme::ECDSA_NISTP384_SHA384, p384::ecdsa::SigningKey, p384::ecdsa::DerSignature, p384::NistP384}
