use std::ffi::c_void;

use net2rust_core::{NetError, NetResult};
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, FreeLibrary, GetLastError, HMODULE};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows::core::{PWSTR, s, w};

use crate::model::RawDnsCacheEntry;

const DNS_FREE_FLAT: i32 = 0;

#[repr(C)]
struct DnsCacheEntryRaw {
    next: *mut DnsCacheEntryRaw,
    name: PWSTR,
    record_type: u16,
    data_length: u16,
    flags: u32,
}

type DnsGetCacheDataTableFn = unsafe extern "system" fn(*mut *mut DnsCacheEntryRaw) -> i32;
type DnsFreeFn = unsafe extern "system" fn(*const c_void, i32);

struct LibraryGuard(HMODULE);

impl Drop for LibraryGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: `self.0` is a valid `HMODULE` returned by `LoadLibraryExW` and freed after all resolved symbols and buffers are dropped.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

struct DnsListGuard {
    head: *mut DnsCacheEntryRaw,
    free_fn: DnsFreeFn,
}

impl Drop for DnsListGuard {
    fn drop(&mut self) {
        let mut cur = self.head;
        let mut steps = 0usize;
        while !cur.is_null() && steps < 100_000 {
            steps += 1;
            // SAFETY: `cur` is a valid `DNS_CACHE_ENTRY` node returned by `DnsGetCacheDataTable`.
            let next = unsafe { (*cur).next };
            // SAFETY: `cur` is still valid until freed below.
            let name = unsafe { (*cur).name };
            if !name.is_null() {
                // SAFETY: Each `DNS_CACHE_ENTRY::pszName` is a separate flat allocation from `dnsapi.dll`.
                unsafe { (self.free_fn)(name.0.cast::<c_void>(), DNS_FREE_FLAT) };
            }
            // SAFETY: Each `DNS_CACHE_ENTRY` node is a flat allocation freed via `DnsFreeFlat` (0),
            // avoiding type confusion with larger `DNS_RECORDW` structs under `DnsFreeRecordList` (1).
            unsafe { (self.free_fn)(cur.cast::<c_void>(), DNS_FREE_FLAT) };
            cur = next;
        }
        self.head = std::ptr::null_mut();
    }
}

/// Dynamically load `dnsapi.dll` and read the local Windows DNS resolver cache via `DnsGetCacheDataTable`.
pub fn query_dns_cache_table() -> NetResult<Vec<RawDnsCacheEntry>> {
    // SAFETY: Loads `dnsapi.dll` strictly from `%SystemRoot%\System32` via `LOAD_LIBRARY_SEARCH_SYSTEM32` (preventing CWD/PATH DLL hijacking).
    let module = unsafe { LoadLibraryExW(w!("dnsapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(|e| NetError::DriverUnavailable(format!("failed to load dnsapi.dll: {e}")))?;
    let _lib_guard = LibraryGuard(module);

    // SAFETY: `module` is a live `dnsapi.dll` handle and `s!(...)` is a static NUL-terminated ANSI symbol name.
    let get_cache_ptr = unsafe { GetProcAddress(module, s!("DnsGetCacheDataTable")) }.ok_or_else(|| {
        NetError::DriverUnavailable("DnsGetCacheDataTable export missing from dnsapi.dll".to_string())
    })?;
    // SAFETY: `module` is a live `dnsapi.dll` handle and `s!("DnsFree")` is a static NUL-terminated ANSI symbol name.
    let free_ptr = unsafe { GetProcAddress(module, s!("DnsFree")) }
        .or_else(|| {
            // SAFETY: Fallback export lookup in live `dnsapi.dll` using static NUL-terminated symbol `DnsRecordListFree`.
            unsafe { GetProcAddress(module, s!("DnsRecordListFree")) }
        })
        .ok_or_else(|| NetError::DriverUnavailable("DnsFree export missing from dnsapi.dll".to_string()))?;

    // SAFETY: `get_cache_ptr` is a non-null `FARPROC` for `DnsGetCacheDataTable`, which matches `unsafe extern "system" fn(*mut *mut DnsCacheEntryRaw) -> i32`.
    let get_cache: DnsGetCacheDataTableFn = unsafe { std::mem::transmute(get_cache_ptr) };
    // SAFETY: `free_ptr` is a non-null `FARPROC` for `DnsFree`/`DnsRecordListFree`, which matches `unsafe extern "system" fn(*const c_void, i32)`.
    let dns_free: DnsFreeFn = unsafe { std::mem::transmute(free_ptr) };

    let mut head: *mut DnsCacheEntryRaw = std::ptr::null_mut();
    // SAFETY: `head` is a valid mutable stack pointer and `_lib_guard` keeps `dnsapi.dll` loaded.
    let ok = unsafe { get_cache(&raw mut head) };
    if ok == 0 && head.is_null() {
        // SAFETY: Reads the calling thread's Win32 last-error code immediately after `DnsGetCacheDataTable`.
        let gle = unsafe { GetLastError() };
        if gle == ERROR_ACCESS_DENIED {
            return Err(NetError::PermissionDenied(
                "DnsGetCacheDataTable returned ERROR_ACCESS_DENIED".to_string(),
            ));
        }
        // Per live host probe, non-elevated/empty DNS cache returns BOOL=0, NULL, GLE=0.
        return Ok(Vec::new());
    }

    let _list_guard = DnsListGuard {
        head,
        free_fn: dns_free,
    };

    let mut out = Vec::new();
    let mut cur = head;
    let mut steps = 0usize;
    while !cur.is_null() && steps < 100_000 {
        steps += 1;
        // SAFETY: `cur` is non-null and points to a `DNS_CACHE_ENTRY` node kept alive until `_list_guard` drops.
        let entry = unsafe { &*cur };
        let name = if entry.name.is_null() {
            String::new()
        } else {
            // SAFETY: `entry.name` is non-null and points to a NUL-terminated UTF-16 string allocated by `dnsapi.dll`.
            unsafe { entry.name.to_string().unwrap_or_default() }
        };
        if !name.is_empty() {
            out.push(RawDnsCacheEntry {
                name,
                record_type: entry.record_type,
                data_length: entry.data_length,
                flags: entry.flags,
            });
        }
        cur = entry.next;
    }

    Ok(out)
}
