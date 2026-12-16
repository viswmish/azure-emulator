// SPDX-License-Identifier: CC0-1.0

//! A small PKCS#12 reader and writer.
//!
//! Reading supports the formats current tools write: unencrypted bags, PBES2
//! (PBKDF2 with HMAC-SHA1/SHA-256, AES-CBC), and the legacy PKCS#12 PBEs
//! (SHA-1 with 3DES or 40-bit RC2). Writing produces what Key Vault hands out for
//! certificates with no password: unencrypted bags with a SHA-1 MAC over an empty
//! password, which OpenSSL, .NET and Java all read.

use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, InnerIvInit, KeyInit, KeyIvInit};
use hmac::{Hmac, Mac};
use sha1_010::Sha1;
use sha2_010::{Digest, Sha256};
use yasna::models::ObjectIdentifier;
use yasna::{ASN1Error, ASN1ErrorKind, BERReader, Tag};

const OID_DATA: &[u64] = &[1, 2, 840, 113549, 1, 7, 1];
const OID_ENCRYPTED_DATA: &[u64] = &[1, 2, 840, 113549, 1, 7, 6];
const OID_KEY_BAG: &[u64] = &[1, 2, 840, 113549, 1, 12, 10, 1, 1];
const OID_SHROUDED_KEY_BAG: &[u64] = &[1, 2, 840, 113549, 1, 12, 10, 1, 2];
const OID_CERT_BAG: &[u64] = &[1, 2, 840, 113549, 1, 12, 10, 1, 3];
const OID_X509_CERT: &[u64] = &[1, 2, 840, 113549, 1, 9, 22, 1];
const OID_LOCAL_KEY_ID: &[u64] = &[1, 2, 840, 113549, 1, 9, 21];
const OID_FRIENDLY_NAME: &[u64] = &[1, 2, 840, 113549, 1, 9, 20];
const OID_SHA1: &[u64] = &[1, 3, 14, 3, 2, 26];
const OID_PBES2: &[u64] = &[1, 2, 840, 113549, 1, 5, 13];
const OID_PBKDF2: &[u64] = &[1, 2, 840, 113549, 1, 5, 12];
const OID_HMAC_SHA1: &[u64] = &[1, 2, 840, 113549, 2, 7];
const OID_HMAC_SHA256: &[u64] = &[1, 2, 840, 113549, 2, 9];
const OID_AES128_CBC: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 2];
const OID_AES192_CBC: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 22];
const OID_AES256_CBC: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];
const OID_PBE_SHA1_3DES: &[u64] = &[1, 2, 840, 113549, 1, 12, 1, 3];
const OID_PBE_SHA1_RC2_40: &[u64] = &[1, 2, 840, 113549, 1, 12, 1, 6];
const OID_PBE_SHA1_RC2_128: &[u64] = &[1, 2, 840, 113549, 1, 12, 1, 5];

fn oid(c: &[u64]) -> ObjectIdentifier {
    ObjectIdentifier::from_slice(c)
}

fn invalid() -> ASN1Error {
    ASN1Error::new(ASN1ErrorKind::Invalid)
}

/// The contents of a PFX: private keys (PKCS#8 DER) and certificates (DER), in order.
#[derive(Debug, Default)]
pub struct Contents {
    pub keys: Vec<Vec<u8>>,
    pub certs: Vec<Vec<u8>>,
}

#[derive(Debug)]
pub enum PfxError {
    Malformed,
    /// Decryption failed: most likely a wrong password.
    Password,
    Unsupported(String),
}

impl std::fmt::Display for PfxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PfxError::Malformed => write!(f, "The PKCS#12 data is malformed."),
            PfxError::Password => write!(f, "The PKCS#12 data could not be decrypted: the password is wrong."),
            PfxError::Unsupported(a) => write!(f, "The PKCS#12 data uses an unsupported encryption algorithm ({a})."),
        }
    }
}

fn read_content_info(r: BERReader) -> Result<(ObjectIdentifier, Vec<u8>), ASN1Error> {
    r.read_sequence(|r| {
        let t = r.next().read_oid()?;
        let body = r.next().read_tagged(Tag::context(0), |r| r.read_der())?;
        Ok((t, body))
    })
}

fn read_alg(der: &[u8]) -> Result<(ObjectIdentifier, Option<Vec<u8>>), PfxError> {
    yasna::parse_ber(der, |r| {
        r.read_sequence(|r| {
            let o = r.next().read_oid()?;
            let p = r.read_optional(|r| r.read_der())?;
            Ok((o, p))
        })
    })
    .map_err(|_| PfxError::Malformed)
}

/// RFC 7292 appendix B: the PKCS#12 key derivation function, with SHA-1.
fn pkcs12_kdf(password_bmp: &[u8], salt: &[u8], iterations: u64, id: u8, len: usize) -> Vec<u8> {
    const U: usize = 20;
    const V: usize = 64;
    let d = vec![id; V];
    let fill = |src: &[u8]| -> Vec<u8> {
        if src.is_empty() {
            return vec![];
        }
        let n = V * src.len().div_ceil(V);
        (0..n).map(|i| src[i % src.len()]).collect()
    };
    let mut i_buf = fill(salt);
    i_buf.extend(fill(password_bmp));
    let mut out = Vec::new();
    while out.len() < len {
        let mut a = Sha1::new().chain_update(&d).chain_update(&i_buf).finalize().to_vec();
        for _ in 1..iterations.max(1) {
            a = Sha1::digest(&a).to_vec();
        }
        out.extend_from_slice(&a[..U.min(len - out.len())]);
        if out.len() >= len {
            break;
        }
        let b: Vec<u8> = (0..V).map(|k| a[k % U]).collect();
        for chunk in i_buf.chunks_mut(V) {
            let mut carry = 1u16;
            for k in (0..V).rev() {
                let s = chunk[k] as u16 + b[k] as u16 + carry;
                chunk[k] = s as u8;
                carry = s >> 8;
            }
        }
    }
    out
}

fn pbkdf2<M: Mac + KeyInit + Clone>(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let prf = <M as KeyInit>::new_from_slice(password).expect("HMAC takes any key length");
    for (i, chunk) in out.chunks_mut(M::output_size()).enumerate() {
        let mut m = prf.clone();
        m.update(salt);
        m.update(&((i as u32) + 1).to_be_bytes());
        let mut u = m.finalize().into_bytes().to_vec();
        let mut t = u.clone();
        for _ in 1..iterations {
            let mut m = prf.clone();
            m.update(&u);
            u = m.finalize().into_bytes().to_vec();
            t.iter_mut().zip(&u).for_each(|(a, b)| *a ^= b);
        }
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

fn bmp(password: &str) -> Vec<u8> {
    let mut v: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_be_bytes()).collect();
    v.extend([0, 0]);
    v
}

fn cbc_decrypt<C: BlockDecryptMut + cbc::cipher::BlockCipher + KeyInit>(key: &[u8], iv: &[u8], ct: &[u8]) -> Result<Vec<u8>, PfxError> {
    cbc::Decryptor::<C>::new_from_slices(key, iv).map_err(|_| PfxError::Malformed)?.decrypt_padded_vec_mut::<Pkcs7>(ct).map_err(|_| PfxError::Password)
}

/// Decrypt with the algorithm an `AlgorithmIdentifier` names.
fn decrypt(alg_der: &[u8], password: &str, ct: &[u8]) -> Result<Vec<u8>, PfxError> {
    let (alg, params) = read_alg(alg_der)?;
    let params = params.ok_or(PfxError::Malformed)?;
    let c = alg.components().as_slice();
    if c == OID_PBES2 {
        let (kdf, enc) = yasna::parse_ber(&params, |r| r.read_sequence(|r| Ok((r.next().read_der()?, r.next().read_der()?)))).map_err(|_| PfxError::Malformed)?;
        let (kdf_oid, kdf_params) = read_alg(&kdf)?;
        if kdf_oid.components().as_slice() != OID_PBKDF2 {
            return Err(PfxError::Unsupported(kdf_oid.to_string()));
        }
        let (salt, iter, key_len, prf) = yasna::parse_ber(&kdf_params.ok_or(PfxError::Malformed)?, |r| {
            r.read_sequence(|r| {
                let salt = r.next().read_bytes()?;
                let iter = r.next().read_u32()?;
                let key_len = r.read_optional(|r| r.read_u32())?;
                let prf = r.read_optional(|r| r.read_der())?;
                Ok((salt, iter, key_len, prf))
            })
        })
        .map_err(|_| PfxError::Malformed)?;
        let (enc_oid, iv) = read_alg(&enc)?;
        let iv = yasna::parse_ber(&iv.ok_or(PfxError::Malformed)?, |r| r.read_bytes()).map_err(|_| PfxError::Malformed)?;
        let klen = match enc_oid.components().as_slice() {
            OID_AES128_CBC => 16,
            OID_AES192_CBC => 24,
            OID_AES256_CBC => 32,
            other => return Err(PfxError::Unsupported(oid(other).to_string())),
        };
        let mut key = vec![0u8; key_len.map(|k| k as usize).unwrap_or(klen)];
        let prf_oid = match &prf {
            Some(p) => read_alg(p)?.0.components().clone(),
            None => OID_HMAC_SHA1.to_vec(),
        };
        match prf_oid.as_slice() {
            OID_HMAC_SHA1 => pbkdf2::<Hmac<Sha1>>(password.as_bytes(), &salt, iter, &mut key),
            OID_HMAC_SHA256 => pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, iter, &mut key),
            other => return Err(PfxError::Unsupported(oid(other).to_string())),
        }
        return match klen {
            16 => cbc_decrypt::<aes::Aes128>(&key, &iv, ct),
            24 => cbc_decrypt::<aes::Aes192>(&key, &iv, ct),
            _ => cbc_decrypt::<aes::Aes256>(&key, &iv, ct),
        };
    }
    let (salt, iter) = yasna::parse_ber(&params, |r| r.read_sequence(|r| Ok((r.next().read_bytes()?, r.next().read_u64()?)))).map_err(|_| PfxError::Malformed)?;
    // OpenSSL treats an empty password as either no bytes or a BMP NUL.
    let candidates: Vec<Vec<u8>> = if password.is_empty() { vec![bmp(""), vec![]] } else { vec![bmp(password)] };
    let mut last = PfxError::Password;
    for pw in candidates {
        let result = match c {
            OID_PBE_SHA1_3DES => {
                let key = pkcs12_kdf(&pw, &salt, iter, 1, 24);
                let iv = pkcs12_kdf(&pw, &salt, iter, 2, 8);
                cbc_decrypt::<des::TdesEde3>(&key, &iv, ct)
            }
            OID_PBE_SHA1_RC2_40 | OID_PBE_SHA1_RC2_128 => {
                let (klen, bits) = if c == OID_PBE_SHA1_RC2_40 { (5, 40) } else { (16, 128) };
                let key = pkcs12_kdf(&pw, &salt, iter, 1, klen);
                let iv = pkcs12_kdf(&pw, &salt, iter, 2, 8);
                let cipher = rc2::Rc2::new_with_eff_key_len(&key, bits);
                cbc::Decryptor::<rc2::Rc2>::inner_iv_slice_init(cipher, &iv).map_err(|_| PfxError::Malformed).and_then(|d| d.decrypt_padded_vec_mut::<Pkcs7>(ct).map_err(|_| PfxError::Password))
            }
            _ => return Err(PfxError::Unsupported(alg.to_string())),
        };
        match result {
            Ok(v) => return Ok(v),
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn read_safe_contents(data: &[u8], password: &str, out: &mut Contents) -> Result<(), PfxError> {
    let bags: Vec<(ObjectIdentifier, Vec<u8>)> = yasna::parse_ber(data, |r| {
        r.collect_sequence_of(|r| {
            r.read_sequence(|r| {
                let id = r.next().read_oid()?;
                let value = r.next().read_tagged(Tag::context(0), |r| r.read_der())?;
                r.read_optional(|r| r.read_der())?;
                Ok((id, value))
            })
        })
    })
    .map_err(|_| PfxError::Malformed)?;
    for (id, value) in bags {
        match id.components().as_slice() {
            OID_KEY_BAG => out.keys.push(value),
            OID_SHROUDED_KEY_BAG => {
                let (alg, ct) = yasna::parse_ber(&value, |r| r.read_sequence(|r| Ok((r.next().read_der()?, r.next().read_bytes()?)))).map_err(|_| PfxError::Malformed)?;
                out.keys.push(decrypt(&alg, password, &ct)?);
            }
            OID_CERT_BAG => {
                let (t, cert) = yasna::parse_ber(&value, |r| {
                    r.read_sequence(|r| {
                        let t = r.next().read_oid()?;
                        let c = r.next().read_tagged(Tag::context(0), |r| r.read_bytes())?;
                        Ok((t, c))
                    })
                })
                .map_err(|_| PfxError::Malformed)?;
                if t.components().as_slice() == OID_X509_CERT {
                    out.certs.push(cert);
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub fn parse(der: &[u8], password: &str) -> Result<Contents, PfxError> {
    let (t, body) = yasna::parse_ber(der, |r| {
        r.read_sequence(|r| {
            let _version = r.next().read_u8()?;
            let ci = read_content_info(r.next())?;
            r.read_optional(|r| r.read_der())?;
            Ok(ci)
        })
    })
    .map_err(|_| PfxError::Malformed)?;
    if t.components().as_slice() != OID_DATA {
        return Err(PfxError::Unsupported("public-key protected PFX".into()));
    }
    let auth_safe = yasna::parse_ber(&body, |r| r.read_bytes()).map_err(|_| PfxError::Malformed)?;
    let infos: Vec<(ObjectIdentifier, Vec<u8>)> = yasna::parse_ber(&auth_safe, |r| r.collect_sequence_of(read_content_info)).map_err(|_| PfxError::Malformed)?;
    let mut out = Contents::default();
    for (t, body) in infos {
        match t.components().as_slice() {
            OID_DATA => {
                let data = yasna::parse_ber(&body, |r| r.read_bytes()).map_err(|_| PfxError::Malformed)?;
                read_safe_contents(&data, password, &mut out)?;
            }
            OID_ENCRYPTED_DATA => {
                let (alg, ct) = yasna::parse_ber(&body, |r| {
                    r.read_sequence(|r| {
                        let _v = r.next().read_u8()?;
                        r.next().read_sequence(|r| {
                            let _ct = r.next().read_oid()?;
                            let alg = r.next().read_der()?;
                            let ct = r.read_optional(|r| r.read_tagged_implicit(Tag::context(0), |r| r.read_bytes()))?;
                            Ok((alg, ct.ok_or_else(invalid)?))
                        })
                    })
                })
                .map_err(|_| PfxError::Malformed)?;
                let data = decrypt(&alg, password, &ct)?;
                read_safe_contents(&data, password, &mut out)?;
            }
            _ => return Err(PfxError::Unsupported(t.to_string())),
        }
    }
    Ok(out)
}

/// Build a PFX with no password: the key (PKCS#8 DER) if any, then the leaf and chain.
pub fn build(key: Option<&[u8]>, certs: &[Vec<u8>], friendly_name: &str) -> Vec<u8> {
    let local_id = certs.first().map(|c| Sha1::digest(c).to_vec()).unwrap_or_default();
    let attrs = |w: yasna::DERWriter, with_id: bool| {
        w.write_set(|w| {
            if with_id {
                w.next().write_sequence(|w| {
                    w.next().write_oid(&oid(OID_LOCAL_KEY_ID));
                    w.next().write_set(|w| w.next().write_bytes(&local_id));
                });
            }
            w.next().write_sequence(|w| {
                w.next().write_oid(&oid(OID_FRIENDLY_NAME));
                w.next().write_set(|w| w.next().write_bmp_string(friendly_name));
            });
        })
    };
    let cert_bags = yasna::construct_der(|w| {
        w.write_sequence_of(|w| {
            for (i, c) in certs.iter().enumerate() {
                w.next().write_sequence(|w| {
                    w.next().write_oid(&oid(OID_CERT_BAG));
                    w.next().write_tagged(Tag::context(0), |w| {
                        w.write_sequence(|w| {
                            w.next().write_oid(&oid(OID_X509_CERT));
                            w.next().write_tagged(Tag::context(0), |w| w.write_bytes(c));
                        })
                    });
                    if i == 0 {
                        attrs(w.next(), true);
                    }
                });
            }
        })
    });
    let key_bags = key.map(|k| {
        yasna::construct_der(|w| {
            w.write_sequence_of(|w| {
                w.next().write_sequence(|w| {
                    w.next().write_oid(&oid(OID_KEY_BAG));
                    w.next().write_tagged(Tag::context(0), |w| w.write_der(k));
                    attrs(w.next(), !certs.is_empty());
                });
            })
        })
    });
    let data_info = |w: yasna::DERWriter, data: &[u8]| {
        w.write_sequence(|w| {
            w.next().write_oid(&oid(OID_DATA));
            w.next().write_tagged(Tag::context(0), |w| w.write_bytes(data));
        })
    };
    let auth_safe = yasna::construct_der(|w| {
        w.write_sequence_of(|w| {
            if let Some(k) = &key_bags {
                data_info(w.next(), k);
            }
            data_info(w.next(), &cert_bags);
        })
    });
    let salt: [u8; 8] = rand::random();
    let iterations = 2048u64;
    let mac_key = pkcs12_kdf(&bmp(""), &salt, iterations, 3, 20);
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(&mac_key).expect("any key length");
    mac.update(&auth_safe);
    let digest = mac.finalize().into_bytes().to_vec();
    yasna::construct_der(|w| {
        w.write_sequence(|w| {
            w.next().write_u8(3);
            data_info(w.next(), &auth_safe);
            w.next().write_sequence(|w| {
                w.next().write_sequence(|w| {
                    w.next().write_sequence(|w| {
                        w.next().write_oid(&oid(OID_SHA1));
                        w.next().write_null();
                    });
                    w.next().write_bytes(&digest);
                });
                w.next().write_bytes(&salt);
                w.next().write_u64(iterations);
            });
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let pfx = build(Some(&[0x30, 0x03, 0x02, 0x01, 0x00]), &[vec![0x30, 0x00]], "x");
        let c = parse(&pfx, "").unwrap();
        assert_eq!(c.keys, vec![vec![0x30, 0x03, 0x02, 0x01, 0x00]]);
        assert_eq!(c.certs, vec![vec![0x30, 0x00]]);
    }

    #[test]
    fn pbkdf2_vector() {
        // RFC 6070 test 2.
        let mut out = [0u8; 20];
        pbkdf2::<Hmac<Sha1>>(b"password", b"salt", 2, &mut out);
        assert_eq!(out[..4], [0xea, 0x6c, 0x01, 0x4d]);
    }
}
