//! `--touch`: asks for the key through PAM service `better-sudo-touch`. Exit 0 means PAM accepted.
use std::ffi::{CString, c_char, c_int, c_void};

#[repr(C)]
struct Conv {
    conv: extern "C" fn(c_int, *mut *const c_void, *mut *mut c_void, *mut c_void) -> c_int,
    data: *mut c_void,
}
unsafe extern "C" {
    fn pam_start(service: *const c_char, user: *const c_char, conv: *const Conv, handle: *mut *mut c_void) -> c_int;
    fn pam_authenticate(handle: *mut c_void, flags: c_int) -> c_int;
    fn pam_end(handle: *mut c_void, status: c_int) -> c_int;
}
const PAM_CONV_ERR: c_int = 19;

/// There is nobody to answer a prompt here: any PAM module that asks something fails.
extern "C" fn no_conversation(_: c_int, _: *mut *const c_void, _: *mut *mut c_void, _: *mut c_void) -> c_int {
    PAM_CONV_ERR
}

pub fn run() -> i32 {
    let (service, user) = (CString::new("better-sudo-touch").unwrap(), CString::new("root").unwrap());
    let conv = Conv { conv: no_conversation, data: std::ptr::null_mut() };
    let mut handle = std::ptr::null_mut();
    // SAFETY: all pointers outlive the handle, which pam_end frees.
    unsafe {
        if pam_start(service.as_ptr(), user.as_ptr(), &conv, &mut handle) != 0 {
            return 2;
        }
        let status = pam_authenticate(handle, 0);
        pam_end(handle, status);
        i32::from(status != 0)
    }
}
