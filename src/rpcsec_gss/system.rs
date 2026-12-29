//! Dynamically loaded RFC 2744 GSS C bindings. No native library is linked.

use std::ffi::{CString, c_char, c_int, c_void};
use std::fmt;
use std::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::{GssAcceptor, GssAcceptorContext, GssContext, GssProvider, GssStep, protocol};
use crate::Result;

type Handle = *mut c_void;

#[repr(C)]
struct Buffer {
    length: usize,
    value: *mut c_void,
}

impl Buffer {
    fn input(bytes: &[u8]) -> Self {
        Self {
            length: bytes.len(),
            value: bytes.as_ptr().cast_mut().cast(),
        }
    }

    fn empty() -> Self {
        Self {
            length: 0,
            value: ptr::null_mut(),
        }
    }
}

#[repr(C)]
struct Oid {
    length: u32,
    elements: *mut c_void,
}

impl Oid {
    fn new(bytes: &[u8]) -> Self {
        Self {
            length: bytes.len() as u32,
            elements: bytes.as_ptr().cast_mut().cast(),
        }
    }
}

type ImportName =
    unsafe extern "system" fn(*mut u32, *const Buffer, *const Oid, *mut Handle) -> u32;
type ReleaseName = unsafe extern "system" fn(*mut u32, *mut Handle) -> u32;
type Init = unsafe extern "system" fn(
    *mut u32,
    Handle,
    *mut Handle,
    Handle,
    *const Oid,
    u32,
    u32,
    Handle,
    *const Buffer,
    *mut *mut Oid,
    *mut Buffer,
    *mut u32,
    *mut u32,
) -> u32;
type Delete = unsafe extern "system" fn(*mut u32, *mut Handle, *mut Buffer) -> u32;
type ReleaseBuffer = unsafe extern "system" fn(*mut u32, *mut Buffer) -> u32;
type GetMic = unsafe extern "system" fn(*mut u32, Handle, u32, *const Buffer, *mut Buffer) -> u32;
type VerifyMic =
    unsafe extern "system" fn(*mut u32, Handle, *const Buffer, *const Buffer, *mut u32) -> u32;
type Wrap = unsafe extern "system" fn(
    *mut u32,
    Handle,
    c_int,
    u32,
    *const Buffer,
    *mut c_int,
    *mut Buffer,
) -> u32;
type Unwrap = unsafe extern "system" fn(
    *mut u32,
    Handle,
    *const Buffer,
    *mut Buffer,
    *mut c_int,
    *mut u32,
) -> u32;
type DisplayStatus =
    unsafe extern "system" fn(*mut u32, u32, c_int, *const Oid, *mut u32, *mut Buffer) -> u32;

#[repr(C)]
struct OidSet {
    count: usize,
    elements: *mut Oid,
}
#[repr(C)]
struct KeyValue {
    key: *const c_char,
    value: *const c_char,
}
#[repr(C)]
struct KeyValues {
    count: u32,
    elements: *mut KeyValue,
}
type Acquire = unsafe extern "system" fn(
    *mut u32,
    Handle,
    u32,
    *const OidSet,
    c_int,
    *mut Handle,
    *mut *mut OidSet,
    *mut u32,
) -> u32;
type AcquireFrom = unsafe extern "system" fn(
    *mut u32,
    Handle,
    u32,
    *const OidSet,
    c_int,
    *const KeyValues,
    *mut Handle,
    *mut *mut OidSet,
    *mut u32,
) -> u32;
type ReleaseCred = unsafe extern "system" fn(*mut u32, *mut Handle) -> u32;
type Accept = unsafe extern "system" fn(
    *mut u32,
    *mut Handle,
    Handle,
    *const Buffer,
    Handle,
    *mut Handle,
    *mut *mut Oid,
    *mut Buffer,
    *mut u32,
    *mut u32,
    *mut Handle,
) -> u32;
type DisplayName = unsafe extern "system" fn(*mut u32, Handle, *mut Buffer, *mut *mut Oid) -> u32;

struct Api {
    // The library must remain loaded for every function pointer and context.
    _library: libloading::Library,
    import_name: ImportName,
    release_name: ReleaseName,
    init: Init,
    delete: Delete,
    release_buffer: ReleaseBuffer,
    get_mic: GetMic,
    verify_mic: VerifyMic,
    wrap: Wrap,
    unwrap: Unwrap,
    display_status: DisplayStatus,
    acquire: Acquire,
    acquire_from: Option<AcquireFrom>,
    release_cred: ReleaseCred,
    accept: Accept,
    display_name: DisplayName,
}

impl fmt::Debug for Api {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SystemGssApi")
    }
}

impl Api {
    fn load() -> Result<Self> {
        #[cfg(target_os = "macos")]
        const LIBRARIES: &[&str] = &["/System/Library/Frameworks/GSS.framework/GSS"];
        #[cfg(windows)]
        const LIBRARIES: &[&str] = &["gssapi64.dll", "gssapi32.dll"];
        #[cfg(not(any(target_os = "macos", windows)))]
        const LIBRARIES: &[&str] = &["libgssapi_krb5.so.2", "libgssapi.so.3", "libgssapi.so"];
        let mut last = String::new();
        for &path in LIBRARIES {
            // SAFETY: These are the platform's standard GSS libraries. Symbols
            // below are checked at load time and have RFC 2744 C signatures.
            let library = match unsafe { libloading::Library::new(path) } {
                Ok(library) => library,
                Err(error) => {
                    last = error.to_string();
                    continue;
                }
            };
            // SAFETY: We retain the Library for the lifetime of all copied symbols.
            unsafe {
                macro_rules! symbol {
                    ($name:literal, $ty:ty) => {
                        *library
                            .get::<$ty>(concat!($name, "\0").as_bytes())
                            .map_err(|error| {
                                protocol(format!("loading GSS symbol {}: {error}", $name))
                            })?
                    };
                }
                return Ok(Self {
                    import_name: symbol!("gss_import_name", ImportName),
                    release_name: symbol!("gss_release_name", ReleaseName),
                    init: symbol!("gss_init_sec_context", Init),
                    delete: symbol!("gss_delete_sec_context", Delete),
                    release_buffer: symbol!("gss_release_buffer", ReleaseBuffer),
                    get_mic: symbol!("gss_get_mic", GetMic),
                    verify_mic: symbol!("gss_verify_mic", VerifyMic),
                    wrap: symbol!("gss_wrap", Wrap),
                    unwrap: symbol!("gss_unwrap", Unwrap),
                    display_status: symbol!("gss_display_status", DisplayStatus),
                    acquire: symbol!("gss_acquire_cred", Acquire),
                    acquire_from: library
                        .get::<AcquireFrom>(b"gss_acquire_cred_from\0")
                        .ok()
                        .map(|symbol| *symbol),
                    release_cred: symbol!("gss_release_cred", ReleaseCred),
                    accept: symbol!("gss_accept_sec_context", Accept),
                    display_name: symbol!("gss_display_name", DisplayName),
                    _library: library,
                });
            }
        }
        Err(protocol(format!(
            "system Kerberos GSS library unavailable: {last}"
        )))
    }

    fn take_buffer(&self, buffer: &mut Buffer) -> Vec<u8> {
        // SAFETY: GSS owns a buffer of `length` bytes until release_buffer. GSS
        // permits a null pointer for an empty buffer; do not create a null slice.
        unsafe {
            let result = if buffer.length == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(buffer.value.cast::<u8>(), buffer.length).to_vec()
            };
            (self.release_buffer)(&mut 0, buffer);
            result
        }
    }

    fn status(&self, operation: &str, major: u32, minor: u32) -> crate::Error {
        let mut details = Vec::new();
        for (code, kind) in [(major, 1), (minor, 2)] {
            let mut context = 0;
            for _ in 0..8 {
                let mut output = Buffer::empty();
                // SAFETY: All output pointers refer to live variables; a null
                // mechanism requests the default mechanism's status strings.
                let result = unsafe {
                    (self.display_status)(
                        &mut 0,
                        code,
                        kind,
                        ptr::null(),
                        &mut context,
                        &mut output,
                    )
                };
                let message = self.take_buffer(&mut output);
                if result != 0 {
                    break;
                }
                details.push(String::from_utf8_lossy(&message).into_owned());
                if context == 0 {
                    break;
                }
            }
        }
        protocol(format!(
            "{operation}: {} (major={major:#x}, minor={minor:#x})",
            details.join("; ")
        ))
    }
}

#[derive(Debug)]
pub(super) struct SystemProvider {
    api: Arc<Api>,
    service_name: String,
}

impl SystemProvider {
    pub(super) fn new(service_name: String) -> Result<Self> {
        let Some((service, host)) = service_name.split_once('@') else {
            return Err(protocol(
                "Kerberos target must be a host-based service name such as nfs@server.example.com",
            ));
        };
        if service.is_empty() || host.is_empty() || service_name.as_bytes().contains(&0) {
            return Err(protocol("invalid Kerberos host-based service name"));
        }
        Ok(Self {
            api: Arc::new(Api::load()?),
            service_name,
        })
    }
}

impl GssProvider for SystemProvider {
    fn for_server(&self, host: &str) -> Result<Arc<dyn GssProvider>> {
        Ok(Arc::new(Self {
            api: self.api.clone(),
            // Importing this host-based name below lets the system Kerberos
            // library apply its configured hostname canonicalization policy.
            service_name: service_for_server(&self.service_name, host)?,
        }))
    }

    fn create(&self) -> Result<Box<dyn GssContext>> {
        let mut target = ptr::null_mut();
        let mut minor = 0;
        let name = Buffer::input(self.service_name.as_bytes());
        // GSS_C_NT_HOSTBASED_SERVICE, 1.2.840.113554.1.2.1.4.
        let name_type = Oid::new(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 1, 4]);
        // SAFETY: RFC 2744 signature, valid input and output pointers.
        let major = unsafe { (self.api.import_name)(&mut minor, &name, &name_type, &mut target) };
        if major != 0 {
            return Err(self.api.status("gss_import_name", major, minor));
        }
        Ok(Box::new(SystemContext {
            api: self.api.clone(),
            target,
            context: ptr::null_mut(),
            flags: 0,
            refresh_after: None,
        }))
    }
}

fn service_for_server(service_name: &str, host: &str) -> Result<String> {
    if host.is_empty() || host.bytes().any(|byte| matches!(byte, 0 | b'@' | b'/')) {
        return Err(protocol("invalid Kerberos data-server hostname"));
    }
    let (service, _) = service_name
        .split_once('@')
        .ok_or_else(|| protocol("invalid Kerberos host-based service name"))?;
    Ok(format!("{service}@{host}"))
}

const KERBEROS_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2];

#[derive(Debug)]
pub(super) struct SystemAcceptor {
    credentials: Arc<AcceptorCredentials>,
}

struct AcceptorCredentials {
    api: Arc<Api>,
    handle: Handle,
}
impl fmt::Debug for AcceptorCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KerberosAcceptorCredentials")
    }
}
// SAFETY: GSS acceptor credentials are immutable during concurrent acceptance.
// Every security context is separately owned and exclusively accessed.
unsafe impl Send for AcceptorCredentials {}
unsafe impl Sync for AcceptorCredentials {}
impl Drop for AcceptorCredentials {
    fn drop(&mut self) {
        // SAFETY: This is the final credential owner; the API remains loaded.
        unsafe {
            (self.api.release_cred)(&mut 0, &mut self.handle);
        }
    }
}

impl SystemAcceptor {
    pub(super) fn new(service_name: String, keytab: Option<&std::path::Path>) -> Result<Self> {
        let provider = SystemProvider::new(service_name)?;
        let api = provider.api;
        let name = Buffer::input(provider.service_name.as_bytes());
        let name_type = Oid::new(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 1, 4]);
        let mut target = ptr::null_mut();
        let mut minor = 0;
        // SAFETY: Valid RFC 2744 input and output buffers.
        let major = unsafe { (api.import_name)(&mut minor, &name, &name_type, &mut target) };
        if major != 0 {
            return Err(api.status("gss_import_name", major, minor));
        }
        let acquire = || -> Result<Handle> {
            let mut mechanism = Oid::new(KERBEROS_OID);
            let mechanisms = OidSet {
                count: 1,
                elements: &mut mechanism,
            };
            let mut handle = ptr::null_mut();
            let mut minor = 0;
            let major = if let Some(path) = keytab {
                let acquire_from = api.acquire_from.ok_or_else(|| {
                    protocol("system GSS library lacks explicit keytab credential stores")
                })?;
                #[cfg(unix)]
                let bytes = {
                    use std::os::unix::ffi::OsStrExt;
                    path.as_os_str().as_bytes()
                };
                #[cfg(not(unix))]
                let bytes = path
                    .to_str()
                    .ok_or_else(|| protocol("keytab path is not UTF-8"))?
                    .as_bytes();
                let path = CString::new(bytes).map_err(|_| protocol("keytab path contains NUL"))?;
                let mut item = KeyValue {
                    key: c"keytab".as_ptr(),
                    value: path.as_ptr(),
                };
                let store = KeyValues {
                    count: 1,
                    elements: &mut item,
                };
                // SAFETY: Credential store strings live for the entire call;
                // usage 2 is GSS_C_ACCEPT. No process-global keytab is changed.
                unsafe {
                    acquire_from(
                        &mut minor,
                        target,
                        0,
                        &mechanisms,
                        2,
                        &store,
                        &mut handle,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                }
            } else {
                // SAFETY: Same RFC 2744 acquisition with the default keytab.
                unsafe {
                    (api.acquire)(
                        &mut minor,
                        target,
                        0,
                        &mechanisms,
                        2,
                        &mut handle,
                        ptr::null_mut(),
                        ptr::null_mut(),
                    )
                }
            };
            if major != 0 {
                if !handle.is_null() {
                    // SAFETY: Dispose any partial acquisition result.
                    unsafe {
                        (api.release_cred)(&mut 0, &mut handle);
                    }
                }
                Err(api.status("gss_acquire_cred", major, minor))
            } else {
                Ok(handle)
            }
        };
        let result = acquire();
        // SAFETY: Imported name is no longer needed after acquisition.
        unsafe {
            (api.release_name)(&mut 0, &mut target);
        }
        Ok(Self {
            credentials: Arc::new(AcceptorCredentials {
                api,
                handle: result?,
            }),
        })
    }
}

impl GssAcceptor for SystemAcceptor {
    fn create(&self) -> Result<Box<dyn GssAcceptorContext>> {
        Ok(Box::new(SystemAcceptorContext {
            crypto: SystemContext {
                api: self.credentials.api.clone(),
                target: ptr::null_mut(),
                context: ptr::null_mut(),
                flags: 0,
                refresh_after: None,
            },
            credentials: self.credentials.clone(),
            principal: None,
        }))
    }
}

#[derive(Debug)]
struct SystemAcceptorContext {
    crypto: SystemContext,
    credentials: Arc<AcceptorCredentials>,
    principal: Option<String>,
}
impl GssAcceptorContext for SystemAcceptorContext {
    fn principal(&self) -> Option<&str> {
        self.principal.as_deref()
    }

    fn mechanism_oid(&self) -> Option<&[u8]> {
        // The final accept step rejects any mechanism other than Kerberos V5.
        self.principal.as_ref().map(|_| KERBEROS_OID)
    }
}
impl GssContext for SystemAcceptorContext {
    fn needs_refresh(&self) -> bool {
        self.crypto.needs_refresh()
    }
    fn step(&mut self, token: Option<&[u8]>) -> Result<GssStep> {
        if self.principal.is_some() {
            return Err(protocol("GSS context is already established"));
        }
        let input = Buffer::input(token.unwrap_or_default());
        let mut output = Buffer::empty();
        let mut source = ptr::null_mut();
        let mut mechanism: *mut Oid = ptr::null_mut();
        let mut minor = 0;
        let mut lifetime = 0;
        let api = &self.crypto.api;
        // SAFETY: Context is exclusively owned; all outputs are live. No channel
        // binding is defined by RPCSEC_GSS v1 and delegation is not requested.
        let major = unsafe {
            (api.accept)(
                &mut minor,
                &mut self.crypto.context,
                self.credentials.handle,
                &input,
                ptr::null_mut(),
                &mut source,
                &mut mechanism,
                &mut output,
                &mut self.crypto.flags,
                &mut lifetime,
                ptr::null_mut(),
            )
        };
        let token = api.take_buffer(&mut output);
        let result = (|| {
            if major != 0 && major != 1 {
                return Err(api.status("gss_accept_sec_context", major, minor));
            }
            if major == 0 {
                // SAFETY: GSS supplies a static mechanism OID on success.
                let kerberos = unsafe {
                    !mechanism.is_null()
                        && (*mechanism).length as usize == KERBEROS_OID.len()
                        && !(*mechanism).elements.is_null()
                        && std::slice::from_raw_parts(
                            (*mechanism).elements.cast::<u8>(),
                            KERBEROS_OID.len(),
                        ) == KERBEROS_OID
                };
                if !kerberos
                    || source.is_null()
                    || self.crypto.flags & (2 | 32) != 2 | 32
                    || self.crypto.flags & (4 | 8 | 64) != 0
                {
                    return Err(protocol(
                        "Kerberos context lacks the RPCSEC_GSS authentication properties",
                    ));
                }
                let mut displayed = Buffer::empty();
                let mut minor = 0;
                // SAFETY: Source name belongs to the successful GSS context.
                let status = unsafe {
                    (api.display_name)(&mut minor, source, &mut displayed, ptr::null_mut())
                };
                let bytes = api.take_buffer(&mut displayed);
                if status != 0 {
                    return Err(api.status("gss_display_name", status, minor));
                }
                let principal = String::from_utf8(bytes)
                    .map_err(|_| protocol("Kerberos principal is not UTF-8"))?;
                if principal.is_empty() {
                    return Err(protocol("empty Kerberos principal"));
                }
                self.principal = Some(principal);
                if lifetime != u32::MAX {
                    self.crypto.refresh_after =
                        Instant::now().checked_add(Duration::from_secs(u64::from(lifetime)));
                }
            }
            Ok(GssStep {
                token,
                complete: major == 0,
            })
        })();
        if !source.is_null() {
            // SAFETY: Release the name returned by gss_accept_sec_context.
            unsafe {
                (api.release_name)(&mut 0, &mut source);
            }
        }
        result
    }
    fn get_mic(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        self.crypto.get_mic(message)
    }
    fn verify_mic(&mut self, message: &[u8], mic: &[u8]) -> Result<()> {
        self.crypto.verify_mic(message, mic)
    }
    fn wrap(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        self.crypto.wrap(message)
    }
    fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        self.crypto.unwrap(token)
    }
}

struct SystemContext {
    api: Arc<Api>,
    target: Handle,
    context: Handle,
    flags: u32,
    refresh_after: Option<Instant>,
}

impl fmt::Debug for SystemContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemGssContext")
            .field("established", &(!self.context.is_null()))
            .finish_non_exhaustive()
    }
}

// SAFETY: MIT/Heimdal GSS contexts are movable between threads. Exclusive &mut
// access prevents concurrent operations; the library remains alive through Arc.
unsafe impl Send for SystemContext {}

impl GssContext for SystemContext {
    fn needs_refresh(&self) -> bool {
        self.refresh_after
            .is_some_and(|deadline| Instant::now() >= deadline)
    }

    fn step(&mut self, token: Option<&[u8]>) -> Result<GssStep> {
        let input = Buffer::input(token.unwrap_or_default());
        let mut output = Buffer::empty();
        let mut minor = 0;
        let mut lifetime = 0;
        // Kerberos V5 mechanism, 1.2.840.113554.1.2.2 (no SPNEGO downgrade).
        let mechanism = Oid::new(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2]);
        // Mutual authentication, confidentiality, integrity. RFC 2203 requires
        // GSS replay/sequence flags to be off; RPC sequencing protects messages.
        const FLAGS: u32 = 2 | 16 | 32;
        // SAFETY: All buffers are valid during this call. Null credentials select
        // the default credential cache. GSS owns the returned context/buffer.
        let major = unsafe {
            (self.api.init)(
                &mut minor,
                ptr::null_mut(),
                &mut self.context,
                self.target,
                &mechanism,
                FLAGS,
                0,
                ptr::null_mut(),
                &input,
                ptr::null_mut(),
                &mut output,
                &mut self.flags,
                &mut lifetime,
            )
        };
        let token = self.api.take_buffer(&mut output);
        if major != 0 && major != 1 {
            return Err(self.api.status("gss_init_sec_context", major, minor));
        }
        if major == 0 && self.flags & (2 | 32) != 2 | 32 {
            return Err(protocol(
                "Kerberos context lacks mutual authentication or integrity",
            ));
        }
        if major == 0 && lifetime != u32::MAX {
            // Renew before ticket expiry. A short-lived context retains at
            // least 90% of its lifetime; long-lived contexts get 30s headroom.
            let headroom = 30.min(lifetime / 10);
            self.refresh_after =
                Instant::now().checked_add(Duration::from_secs(u64::from(lifetime - headroom)));
        }
        Ok(GssStep {
            token,
            complete: major == 0,
        })
    }

    fn get_mic(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let input = Buffer::input(message);
        let mut output = Buffer::empty();
        let mut minor = 0;
        // SAFETY: Context is owned by self and buffers are live for this call.
        let major = unsafe { (self.api.get_mic)(&mut minor, self.context, 0, &input, &mut output) };
        let token = self.api.take_buffer(&mut output);
        if major != 0 {
            return Err(self.api.status("gss_get_mic", major, minor));
        }
        Ok(token)
    }

    fn verify_mic(&mut self, message: &[u8], mic: &[u8]) -> Result<()> {
        let message = Buffer::input(message);
        let mic = Buffer::input(mic);
        let mut minor = 0;
        let mut qop = 0;
        // SAFETY: Context is owned by self and buffers are live for this call.
        let major =
            unsafe { (self.api.verify_mic)(&mut minor, self.context, &message, &mic, &mut qop) };
        if major != 0 {
            return Err(self.api.status("gss_verify_mic", major, minor));
        }
        if qop != 0 {
            return Err(protocol("unexpected Kerberos MIC quality of protection"));
        }
        Ok(())
    }

    fn wrap(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let input = Buffer::input(message);
        let mut output = Buffer::empty();
        let mut minor = 0;
        let mut confidential = 0;
        // SAFETY: Context is owned by self and buffers are live for this call.
        let major = unsafe {
            (self.api.wrap)(
                &mut minor,
                self.context,
                1,
                0,
                &input,
                &mut confidential,
                &mut output,
            )
        };
        let token = self.api.take_buffer(&mut output);
        if major != 0 {
            return Err(self.api.status("gss_wrap", major, minor));
        }
        if confidential == 0 {
            return Err(protocol("Kerberos wrap did not encrypt the message"));
        }
        Ok(token)
    }

    fn unwrap(&mut self, token: &[u8]) -> Result<Vec<u8>> {
        let input = Buffer::input(token);
        let mut output = Buffer::empty();
        let mut minor = 0;
        let mut confidential = 0;
        let mut qop = 0;
        // SAFETY: Context is owned by self and buffers are live for this call.
        let major = unsafe {
            (self.api.unwrap)(
                &mut minor,
                self.context,
                &input,
                &mut output,
                &mut confidential,
                &mut qop,
            )
        };
        let data = self.api.take_buffer(&mut output);
        if major != 0 {
            return Err(self.api.status("gss_unwrap", major, minor));
        }
        if confidential == 0 || qop != 0 {
            return Err(protocol(
                "Kerberos reply lacks requested confidentiality or QOP",
            ));
        }
        Ok(data)
    }
}

impl Drop for SystemContext {
    fn drop(&mut self) {
        // SAFETY: The context/name belong to this object, and the loaded library
        // remains alive until after Drop. Null output discards any deletion token.
        unsafe {
            if !self.context.is_null() {
                (self.api.delete)(&mut 0, &mut self.context, ptr::null_mut());
            }
            if !self.target.is_null() {
                (self.api.release_name)(&mut 0, &mut self.target);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires the disposable docker Kerberos realm"]
    fn system_acceptor_authenticates_principal_and_protects_both_directions() {
        let provider = SystemProvider::new("nfs@nfs-kerberos.test".into()).unwrap();
        let acceptor = SystemAcceptor::new(
            "nfs@nfs-kerberos.test".into(),
            Some(std::path::Path::new("/etc/krb5.keytab")),
        )
        .unwrap();
        let mut client = provider.create().unwrap();
        let mut server = acceptor.create().unwrap();
        let initial = client.step(None).unwrap();
        let accepted = server.step(Some(&initial.token)).unwrap();
        assert!(accepted.complete);
        assert!(client.step(Some(&accepted.token)).unwrap().complete);
        assert_eq!(server.principal(), Some("root@NFS.TEST"));
        let mic = client.get_mic(b"client message").unwrap();
        server.verify_mic(b"client message", &mic).unwrap();
        assert!(server.verify_mic(b"tampered message", &mic).is_err());
        let encrypted = client.wrap(b"confidential request").unwrap();
        assert_eq!(server.unwrap(&encrypted).unwrap(), b"confidential request");
        let mic = server.get_mic(b"server message").unwrap();
        client.verify_mic(b"server message", &mic).unwrap();
        let encrypted = server.wrap(b"confidential response").unwrap();
        assert_eq!(client.unwrap(&encrypted).unwrap(), b"confidential response");
        let mut tampered = encrypted;
        *tampered.last_mut().unwrap() ^= 1;
        assert!(client.unwrap(&tampered).is_err());
    }

    #[test]
    fn selects_data_server_host_without_reusing_metadata_principal() {
        assert_eq!(
            service_for_server("nfs@metadata.example.com", "data.example.com").unwrap(),
            "nfs@data.example.com"
        );
        assert_eq!(
            service_for_server("nfs@metadata.example.com", "192.0.2.1").unwrap(),
            "nfs@192.0.2.1"
        );
        assert!(service_for_server("nfs@metadata.example.com", "data@OTHER.REALM").is_err());
    }
}
