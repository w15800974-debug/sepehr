//! Minimal, zero-extra-crate JNI FFI helpers with Modified UTF-8 safety for Android ART.
use std::ffi::{c_void, CStr, CString};
use std::os::raw::c_char;

pub type JNIEnvPtr = *mut *const *const c_void;
pub type JClass = *mut c_void;
pub type JString = *mut c_void;
pub type JBoolean = u8;
pub type JInt = i32;

const SLOT_NEW_STRING_UTF: usize = 167;
const SLOT_GET_STRING_UTF_CHARS: usize = 169;
const SLOT_RELEASE_STRING_UTF_CHARS: usize = 170;

type FnNewStringUtf = unsafe extern "system" fn(JNIEnvPtr, *const c_char) -> JString;
type FnGetStringUtfChars =
    unsafe extern "system" fn(JNIEnvPtr, JString, *mut JBoolean) -> *const c_char;
type FnReleaseStringUtfChars = unsafe extern "system" fn(JNIEnvPtr, JString, *const c_char);

/// Encode standard Rust UTF-8 into Java Modified UTF-8 (NUL -> `0xC0 0x80`,
/// supplemental codepoints `U+10000..=U+10FFFF` -> CESU-8 surrogate pair) so
/// Android ART CheckJNI never aborts on emoji or control characters.
pub fn to_modified_utf8(s: &str) -> CString {
    let mut out = Vec::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if code == 0 {
            out.push(0xC0);
            out.push(0x80);
        } else if code <= 0xFFFF {
            let mut buf = [0u8; 3];
            let encoded = ch.encode_utf8(&mut buf);
            out.extend_from_slice(encoded.as_bytes());
        } else {
            let v = code - 0x1_0000;
            let hi = 0xD800 + (v >> 10);
            let lo = 0xDC00 + (v & 0x3FF);
            push_cesu8_u16(&mut out, hi as u16);
            push_cesu8_u16(&mut out, lo as u16);
        }
    }
    // Safe: all NUL bytes were encoded as 0xC0 0x80 above.
    CString::new(out).unwrap_or_else(|_| CString::default())
}

fn push_cesu8_u16(out: &mut Vec<u8>, u: u16) {
    out.push(0xE0 | ((u >> 12) as u8 & 0x0F));
    out.push(0x80 | ((u >> 6) as u8 & 0x3F));
    out.push(0x80 | (u as u8 & 0x3F));
}

/// Decode Java Modified UTF-8 (including `0xC0 0x80` NUL and CESU-8 surrogate pairs)
/// into standard Rust UTF-8.
pub fn from_modified_utf8(bytes: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if !bytes.windows(2).any(|w| w == [0xC0, 0x80]) {
            return s.to_string();
        }
    }
    let mut u16s = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 < 0x80 {
            u16s.push(b0 as u16);
            i += 1;
        } else if (b0 & 0xE0) == 0xC0 && i + 1 < bytes.len() {
            let b1 = bytes[i + 1];
            let u = (((b0 & 0x1F) as u16) << 6) | ((b1 & 0x3F) as u16);
            u16s.push(u);
            i += 2;
        } else if (b0 & 0xF0) == 0xE0 && i + 2 < bytes.len() {
            let b1 = bytes[i + 1];
            let b2 = bytes[i + 2];
            let u =
                (((b0 & 0x0F) as u16) << 12) | (((b1 & 0x3F) as u16) << 6) | ((b2 & 0x3F) as u16);
            u16s.push(u);
            i += 3;
        } else {
            u16s.push(0xFFFD);
            i += 1;
        }
    }
    String::from_utf16_lossy(&u16s)
}

/// Convert a `jstring` received from Kotlin into a Rust `String`.
///
/// # Safety
/// `env` must be a valid `JNIEnv*` for the current thread and `s` must be null or a valid `jstring`.
pub unsafe fn jstring_to_string(env: JNIEnvPtr, s: JString) -> String {
    if env.is_null() || s.is_null() {
        return String::new();
    }
    let vtable = *env;
    let get_chars: FnGetStringUtfChars =
        std::mem::transmute(*vtable.add(SLOT_GET_STRING_UTF_CHARS));
    let release_chars: FnReleaseStringUtfChars =
        std::mem::transmute(*vtable.add(SLOT_RELEASE_STRING_UTF_CHARS));
    let ptr = get_chars(env, s, std::ptr::null_mut());
    if ptr.is_null() {
        return String::new();
    }
    let bytes = CStr::from_ptr(ptr).to_bytes();
    let out = from_modified_utf8(bytes);
    release_chars(env, s, ptr);
    out
}

/// Convert a Rust `&str` into a newly allocated Java `jstring`.
///
/// # Safety
/// `env` must be a valid `JNIEnv*` for the current thread.
pub unsafe fn string_to_jstring(env: JNIEnvPtr, s: &str) -> JString {
    if env.is_null() {
        return std::ptr::null_mut();
    }
    let vtable = *env;
    let new_str: FnNewStringUtf = std::mem::transmute(*vtable.add(SLOT_NEW_STRING_UTF));
    let cstr = to_modified_utf8(s);
    new_str(env, cstr.as_ptr())
}

#[cfg(target_os = "android")]
#[link(name = "log")]
extern "C" {
    fn __android_log_write(prio: i32, tag: *const c_char, text: *const c_char) -> i32;
}

pub fn log_android(err: bool, msg: &str) {
    #[cfg(target_os = "android")]
    {
        let prio = if err { 6 } else { 4 }; // ANDROID_LOG_ERROR : ANDROID_LOG_INFO
        let ctag = CString::new("SepehrCore").unwrap_or_default();
        let cmsg = to_modified_utf8(msg);
        // SAFETY: valid static NUL-terminated tag and message pointers.
        unsafe {
            let _ = __android_log_write(prio, ctag.as_ptr(), cmsg.as_ptr());
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (err, msg);
    }
}

/// Sink for `sepehr_core::log::set_sink` forwarding structured logs to Android logcat.
pub fn android_log_sink(level: &str, tag: &str, msg: &str) {
    #[cfg(target_os = "android")]
    {
        let prio = match level.chars().next().map(|c| c.to_ascii_uppercase()) {
            Some('E') => 6, // ANDROID_LOG_ERROR
            Some('W') => 5, // ANDROID_LOG_WARN
            Some('D') => 3, // ANDROID_LOG_DEBUG
            _ => 4,         // ANDROID_LOG_INFO
        };
        let full_tag = if tag.is_empty() {
            "SepehrCore".to_string()
        } else {
            format!("Sepehr/{tag}")
        };
        let ctag = to_modified_utf8(&full_tag);
        let cmsg = to_modified_utf8(msg);
        // SAFETY: `ctag` and `cmsg` are valid NUL-terminated Modified UTF-8 strings.
        unsafe {
            let _ = __android_log_write(prio, ctag.as_ptr(), cmsg.as_ptr());
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (level, tag, msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modified_utf8_roundtrips_persian_emoji_and_nul() {
        for sample in [
            "hello",
            "سپهر — ایران",
            "🚀🌐🛡️",
            "a\0b",
            "فلسطین اشغالی 🇮🇷",
        ] {
            let m = to_modified_utf8(sample);
            let back = from_modified_utf8(m.as_bytes());
            assert_eq!(back, sample);
        }
    }
}
