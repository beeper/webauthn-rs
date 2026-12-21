//! Wrappers for [AllowCredentials] and [PublicKeyCredentialDescriptor].
use crate::prelude::WebauthnCError;
use std::pin::Pin;
use webauthn_rs_proto::{AllowCredentials, AuthenticatorTransport, PublicKeyCredentialDescriptor};

use super::{Win10, WinWrapper};

use windows::{
    core::HSTRING,
    w,
    Win32::Networking::WindowsWebServices::{
        WEBAUTHN_CREDENTIAL_EX, WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION, WEBAUTHN_CREDENTIAL_LIST,
        WEBAUTHN_CTAP_TRANSPORT_BLE, WEBAUTHN_CTAP_TRANSPORT_INTERNAL, WEBAUTHN_CTAP_TRANSPORT_NFC,
        WEBAUTHN_CTAP_TRANSPORT_TEST, WEBAUTHN_CTAP_TRANSPORT_USB,
    },
};

// Most constants are `&str`, but APIs expect `HSTRING`... there's no good work-around.
// https://github.com/microsoft/windows-rs/issues/2049
/// [windows::Win32::Networking::WindowsWebServices::WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY]
const CREDENTIAL_TYPE_PUBLIC_KEY: &HSTRING = w!("public-key");
const WEBAUTHN_CTAP_TRANSPORT_HYBRID: u32 = 0x0000_0020;

/// Converts an [AuthenticatorTransport] into a value for
/// [WEBAUTHN_CREDENTIAL_EX::dwTransports]
fn transport_to_native(transport: &AuthenticatorTransport, supports_hybrid: bool) -> u32 {
    match transport {
        AuthenticatorTransport::Ble => WEBAUTHN_CTAP_TRANSPORT_BLE,
        AuthenticatorTransport::Internal => WEBAUTHN_CTAP_TRANSPORT_INTERNAL,
        AuthenticatorTransport::Nfc => WEBAUTHN_CTAP_TRANSPORT_NFC,
        AuthenticatorTransport::Test => WEBAUTHN_CTAP_TRANSPORT_TEST,
        AuthenticatorTransport::Usb => WEBAUTHN_CTAP_TRANSPORT_USB,
        AuthenticatorTransport::Hybrid => {
            if supports_hybrid {
                WEBAUTHN_CTAP_TRANSPORT_HYBRID
            } else {
                0
            }
        }
        AuthenticatorTransport::Unknown => 0,
    }
}

/// Converts a bitmask of native transports into [AuthenticatorTransport].
pub fn native_to_transports(t: u32) -> Vec<AuthenticatorTransport> {
    let mut o: Vec<AuthenticatorTransport> = Vec::new();
    if t & WEBAUTHN_CTAP_TRANSPORT_BLE != 0 {
        o.push(AuthenticatorTransport::Ble);
    }
    if t & WEBAUTHN_CTAP_TRANSPORT_INTERNAL != 0 {
        o.push(AuthenticatorTransport::Internal);
    }
    if t & WEBAUTHN_CTAP_TRANSPORT_NFC != 0 {
        o.push(AuthenticatorTransport::Nfc);
    }
    if t & WEBAUTHN_CTAP_TRANSPORT_TEST != 0 {
        o.push(AuthenticatorTransport::Test);
    }
    if t & WEBAUTHN_CTAP_TRANSPORT_USB != 0 {
        o.push(AuthenticatorTransport::Usb);
    }
    if t & WEBAUTHN_CTAP_TRANSPORT_HYBRID != 0 {
        o.push(AuthenticatorTransport::Hybrid);
    }
    o
}

/// Converts a [`Vec<AuthenticatorTransport>`] into a value for
/// [WEBAUTHN_CREDENTIAL_EX::dwTransports]
fn transports_to_bitmask(
    transports: &Option<Vec<AuthenticatorTransport>>,
    supports_hybrid: bool,
) -> u32 {
    match transports {
        None => 0,
        Some(transports) => transports
            .iter()
            .map(|t| transport_to_native(t, supports_hybrid))
            .fold(0, |acc, t| acc | t),
    }
}

/// Wrapper for [WEBAUTHN_CREDENTIAL_LIST] to ensure pointer lifetime, analogous to
/// [PublicKeyCredentialDescriptor] and [AllowCredentials].
pub struct WinCredentialList {
    /// Native structure, which points to everything else here.
    pub(crate) native: WEBAUTHN_CREDENTIAL_LIST,
    /// Pointers to elements in _l for [WEBAUTHN_CREDENTIAL_LIST::ppCredentials].
    _ptrs: Vec<*mut WEBAUTHN_CREDENTIAL_EX>,
    /// List of credentials
    _l: Vec<WEBAUTHN_CREDENTIAL_EX>,
    /// List of credential IDs, referenced by [WEBAUTHN_CREDENTIAL_EX::pbId]
    _ids: Vec<Vec<u8>>,
}

/// Trait to make [PublicKeyCredentialDescriptor] and [AllowCredentials] look the same.
trait CredentialType: std::fmt::Debug {
    fn type_(&self) -> String;
    fn id(&self) -> Vec<u8>;
    fn transports(&self, supports_hybrid: bool) -> u32;
}

impl CredentialType for PublicKeyCredentialDescriptor {
    fn type_(&self) -> String {
        self.type_.clone()
    }
    fn id(&self) -> Vec<u8> {
        self.id.clone()
    }
    fn transports(&self, supports_hybrid: bool) -> u32 {
        transports_to_bitmask(&self.transports, supports_hybrid)
    }
}

impl CredentialType for AllowCredentials {
    fn type_(&self) -> String {
        self.type_.clone()
    }
    fn id(&self) -> Vec<u8> {
        self.id.clone()
    }
    fn transports(&self, supports_hybrid: bool) -> u32 {
        transports_to_bitmask(&self.transports, supports_hybrid)
    }
}

impl<T: CredentialType> WinWrapper<Vec<T>> for WinCredentialList {
    type NativeType = WEBAUTHN_CREDENTIAL_LIST;
    fn new(credentials: Vec<T>) -> Result<Pin<Box<Self>>, WebauthnCError> {
        // Check that all the credential types are supported.
        for c in credentials.iter() {
            let typ = c.type_();
            if typ != *"public-key" {
                error!("Unsupported credential type: {:?}", c);
                return Err(WebauthnCError::Internal);
            }
        }

        let supports_hybrid = Win10::supports_cable();
        let mut ids: Vec<Vec<u8>> = credentials.iter().map(|c| c.id()).collect();
        let mut l: Vec<WEBAUTHN_CREDENTIAL_EX> = credentials
            .iter()
            .zip(ids.iter_mut())
            .map(|(credential, id)| WEBAUTHN_CREDENTIAL_EX {
                dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
                cbId: id.len() as u32,
                pbId: if id.is_empty() {
                    std::ptr::null_mut()
                } else {
                    id.as_mut_ptr()
                },
                pwszCredentialType: CREDENTIAL_TYPE_PUBLIC_KEY.into(),
                dwTransports: credential.transports(supports_hybrid),
            })
            .collect();

        let mut ptrs: Vec<*mut WEBAUTHN_CREDENTIAL_EX> =
            l.iter_mut().map(|cred| cred as *mut _).collect();

        let native = WEBAUTHN_CREDENTIAL_LIST {
            cCredentials: ptrs.len() as u32,
            ppCredentials: if ptrs.is_empty() {
                std::ptr::null_mut()
            } else {
                ptrs.as_mut_ptr()
            },
        };

        Ok(Box::pin(Self {
            native,
            _ptrs: ptrs,
            _l: l,
            _ids: ids,
        }))
    }

    fn native_ptr(&self) -> &WEBAUTHN_CREDENTIAL_LIST {
        &self.native
    }
}
