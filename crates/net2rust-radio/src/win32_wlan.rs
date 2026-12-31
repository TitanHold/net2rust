use std::ffi::c_void;
use std::mem::size_of;
use std::ptr::{self, null_mut};

use chrono::{DateTime, Utc};
use net2rust_core::{MacAddr, NetError, NetResult, sanitize_wlan_profile_xml};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_PROFILE, ERROR_BUSY, ERROR_DEVICE_NOT_AVAILABLE, ERROR_DEVICE_NOT_CONNECTED,
    ERROR_GEN_FAILURE, ERROR_INVALID_PARAMETER, ERROR_INVALID_STATE, ERROR_MEDIA_OFFLINE, ERROR_NO_MORE_ITEMS,
    ERROR_NO_SYSTEM_RESOURCES, ERROR_NOT_ENOUGH_MEMORY, ERROR_NOT_FOUND, ERROR_NOT_READY, ERROR_NOT_SUPPORTED,
    ERROR_OPERATION_ABORTED, ERROR_REQUEST_ABORTED, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_NOT_ACTIVE,
    ERROR_SUCCESS, HANDLE,
};
use windows::Win32::NetworkManagement::WiFi::{
    DOT11_AUTH_ALGO_80211_OPEN, DOT11_AUTH_ALGO_80211_SHARED_KEY, DOT11_AUTH_ALGO_OWE, DOT11_AUTH_ALGO_RSNA,
    DOT11_AUTH_ALGO_RSNA_PSK, DOT11_AUTH_ALGO_WPA, DOT11_AUTH_ALGO_WPA_NONE, DOT11_AUTH_ALGO_WPA_PSK,
    DOT11_AUTH_ALGO_WPA3, DOT11_AUTH_ALGO_WPA3_ENT, DOT11_AUTH_ALGO_WPA3_SAE, DOT11_AUTH_ALGORITHM, DOT11_BSS_TYPE,
    DOT11_CIPHER_ALGO_BIP, DOT11_CIPHER_ALGO_BIP_CMAC_256, DOT11_CIPHER_ALGO_BIP_GMAC_128,
    DOT11_CIPHER_ALGO_BIP_GMAC_256, DOT11_CIPHER_ALGO_CCMP, DOT11_CIPHER_ALGO_CCMP_256, DOT11_CIPHER_ALGO_GCMP,
    DOT11_CIPHER_ALGO_GCMP_256, DOT11_CIPHER_ALGO_NONE, DOT11_CIPHER_ALGO_TKIP, DOT11_CIPHER_ALGO_WEP,
    DOT11_CIPHER_ALGO_WEP40, DOT11_CIPHER_ALGO_WEP104, DOT11_CIPHER_ALGORITHM, DOT11_PHY_TYPE, DOT11_SSID,
    WLAN_API_VERSION, WLAN_AVAILABLE_NETWORK, WLAN_AVAILABLE_NETWORK_CONNECTED, WLAN_AVAILABLE_NETWORK_HAS_PROFILE,
    WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_ADHOC_PROFILES, WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_MANUAL_HIDDEN_PROFILES,
    WLAN_AVAILABLE_NETWORK_LIST, WLAN_BSS_ENTRY, WLAN_BSS_LIST, WLAN_CONNECTION_ATTRIBUTES,
    WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS, WLAN_HOSTED_NETWORK_PEER_STATE, WLAN_HOSTED_NETWORK_REASON,
    WLAN_HOSTED_NETWORK_STATUS, WLAN_INTERFACE_INFO, WLAN_INTERFACE_INFO_LIST, WLAN_INTERFACE_STATE,
    WLAN_OPCODE_VALUE_TYPE, WLAN_PROFILE_INFO, WLAN_PROFILE_INFO_LIST, WLAN_STATISTICS, WlanCloseHandle,
    WlanDeleteProfile, WlanEnumInterfaces, WlanFreeMemory, WlanGetAvailableNetworkList, WlanGetNetworkBssList,
    WlanGetProfile, WlanGetProfileList, WlanHostedNetworkForceStop, WlanHostedNetworkInitSettings,
    WlanHostedNetworkQueryProperty, WlanHostedNetworkQueryStatus, WlanHostedNetworkSetProperty,
    WlanHostedNetworkStartUsing, WlanHostedNetworkStopUsing, WlanOpenHandle, WlanQueryInterface,
    WlanReasonCodeToString, WlanScan, WlanSetProfile, WlanSetProfilePosition, dot11_BSS_type_any,
    dot11_BSS_type_independent, dot11_BSS_type_infrastructure, dot11_phy_type_dmg, dot11_phy_type_dsss,
    dot11_phy_type_eht, dot11_phy_type_erp, dot11_phy_type_fhss, dot11_phy_type_he, dot11_phy_type_hrdsss,
    dot11_phy_type_ht, dot11_phy_type_irbaseband, dot11_phy_type_ofdm, dot11_phy_type_vht, wlan_connection_mode_auto,
    wlan_connection_mode_discovery_secure, wlan_connection_mode_discovery_unsecure, wlan_connection_mode_profile,
    wlan_connection_mode_temporary_profile, wlan_hosted_network_active, wlan_hosted_network_idle,
    wlan_hosted_network_opcode_connection_settings, wlan_hosted_network_peer_state_authenticated,
    wlan_hosted_network_reason_elevation_required, wlan_hosted_network_reason_gp_denied,
    wlan_hosted_network_reason_service_unavailable, wlan_hosted_network_reason_success,
    wlan_interface_state_ad_hoc_network_formed, wlan_interface_state_associating, wlan_interface_state_authenticating,
    wlan_interface_state_connected, wlan_interface_state_disconnected, wlan_interface_state_disconnecting,
    wlan_interface_state_discovering, wlan_interface_state_not_ready, wlan_intf_opcode_channel_number,
    wlan_intf_opcode_current_connection, wlan_intf_opcode_rssi, wlan_intf_opcode_statistics,
};
use windows::core::{GUID, HSTRING, PCWSTR, PWSTR};

use crate::backend::{
    HostedNetworkPeer, HostedNetworkStatus, WlanAvailableNetwork, WlanBackend, WlanBssRecord, WlanConnectionRecord,
    WlanInterfaceInfo, WlanProfileRecord, normalize_guid_str,
};
use crate::ie_parser::channel_from_freq_khz;
use crate::wlan_xml;

/// STRICT R4: Always pass 0 to `WlanGetProfile` so plaintext key material is never requested.
pub const WLAN_PROFILE_READ_FLAGS: u32 = 0;

struct WlanClient {
    handle: HANDLE,
}

impl WlanClient {
    fn open() -> NetResult<Self> {
        let mut negotiated = 0u32;
        let mut handle = HANDLE::default();
        // SAFETY: `negotiated` and `handle` are valid stack output pointers for `WlanOpenHandle`.
        let rc = unsafe { WlanOpenHandle(WLAN_API_VERSION, None, &raw mut negotiated, &raw mut handle) };
        if rc != ERROR_SUCCESS.0 {
            return Err(map_wlan_error(rc, "WlanOpenHandle"));
        }
        Ok(Self { handle })
    }

    fn handle(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for WlanClient {
    fn drop(&mut self) {
        if !self.handle.is_invalid() {
            // SAFETY: `self.handle` was opened by `WlanOpenHandle` and is closed once when `WlanClient` drops.
            unsafe {
                let _ = WlanCloseHandle(self.handle, None);
            }
        }
    }
}

struct WlanMem<T> {
    ptr: *mut T,
}

impl<T> WlanMem<T> {
    fn from_raw(ptr: *mut T) -> Option<Self> {
        if ptr.is_null() { None } else { Some(Self { ptr }) }
    }

    fn as_ptr(&self) -> *const T {
        self.ptr
    }
}

impl<T> Drop for WlanMem<T> {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` is a non-null heap buffer allocated by the Native Wifi API (`wlanapi.dll`).
            unsafe { WlanFreeMemory(self.ptr as *const c_void) };
        }
    }
}

struct WlanPwstr {
    ptr: PWSTR,
}

impl WlanPwstr {
    fn to_string_lossy(&self) -> String {
        if self.ptr.is_null() {
            return String::new();
        }
        // SAFETY: `self.ptr` is a non-null NUL-terminated UTF-16 buffer returned by `WlanGetProfile` and alive until `Drop`.
        unsafe { self.ptr.to_string().unwrap_or_default() }
    }
}

impl Drop for WlanPwstr {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` was allocated by `WlanGetProfile` and must be released via `WlanFreeMemory`.
            unsafe { WlanFreeMemory(self.ptr.as_ptr() as *const c_void) };
        }
    }
}

pub fn map_wlan_error(code: u32, context: &str) -> NetError {
    if code == ERROR_ACCESS_DENIED.0 {
        return NetError::PermissionDenied(format!(
            "{context}: access denied (Win32 error {code}); check elevation or Windows Location privacy settings"
        ));
    }
    if code == ERROR_SERVICE_NOT_ACTIVE.0 || code == ERROR_SERVICE_DOES_NOT_EXIST.0 {
        return NetError::DriverUnavailable(format!(
            "{context}: WLAN AutoConfig service (wlansvc) unavailable (Win32 error {code})"
        ));
    }
    if code == ERROR_NOT_FOUND.0
        || code == ERROR_DEVICE_NOT_CONNECTED.0
        || code == ERROR_DEVICE_NOT_AVAILABLE.0
        || code == ERROR_NO_MORE_ITEMS.0
    {
        return NetError::HardwareNotFound(format!(
            "{context}: wireless interface or profile not found (Win32 error {code})"
        ));
    }
    if code == ERROR_NOT_SUPPORTED.0 || code == ERROR_INVALID_STATE.0 {
        return NetError::NotSupported(format!(
            "{context}: operation unsupported or invalid interface state (Win32 error {code})"
        ));
    }
    if code == ERROR_NOT_READY.0 || code == ERROR_MEDIA_OFFLINE.0 {
        return NetError::NetworkUnavailable(format!(
            "{context}: wireless radio or media offline (Win32 error {code})"
        ));
    }
    if code == ERROR_INVALID_PARAMETER.0 || code == ERROR_BAD_PROFILE.0 {
        return NetError::InvalidInput(format!("{context}: invalid parameter or profile (Win32 error {code})"));
    }
    if code == ERROR_BUSY.0
        || code == ERROR_GEN_FAILURE.0
        || code == ERROR_NOT_ENOUGH_MEMORY.0
        || code == ERROR_NO_SYSTEM_RESOURCES.0
        || code == ERROR_OPERATION_ABORTED.0
        || code == ERROR_REQUEST_ABORTED.0
    {
        return NetError::DriverUnavailable(format!(
            "{context}: transient WLAN driver or resource error (Win32 error {code})"
        ));
    }
    NetError::Internal(format!("{context}: Win32 WLAN error {code}"))
}

fn reason_code_string(reason_code: u32) -> String {
    if reason_code == 0 {
        return String::new();
    }
    let buf = vec![0u16; 512];
    // SAFETY: `buf` is a live UTF-16 slice whose pointer and length are passed by `windows` to `WlanReasonCodeToString`.
    let rc = unsafe { WlanReasonCodeToString(reason_code, &buf, None) };
    if rc == ERROR_SUCCESS.0 {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    } else {
        format!("reason_code={reason_code}")
    }
}

fn map_wlan_error_with_reason(code: u32, reason: u32, context: &str) -> NetError {
    let base = map_wlan_error(code, context);
    if reason == 0 {
        return base;
    }
    let reason_text = reason_code_string(reason);
    match base {
        NetError::PermissionDenied(m) => NetError::PermissionDenied(format!("{m} [{reason_text}]")),
        NetError::DriverUnavailable(m) => NetError::DriverUnavailable(format!("{m} [{reason_text}]")),
        NetError::HardwareNotFound(m) => NetError::HardwareNotFound(format!("{m} [{reason_text}]")),
        NetError::NetworkUnavailable(m) => NetError::NetworkUnavailable(format!("{m} [{reason_text}]")),
        NetError::InvalidInput(m) => NetError::InvalidInput(format!("{m} [{reason_text}]")),
        NetError::NotSupported(m) => NetError::NotSupported(format!("{m} [{reason_text}]")),
        NetError::Internal(m) => NetError::Internal(format!("{m} [{reason_text}]")),
        other => other,
    }
}

fn guid_to_string(g: &GUID) -> String {
    format!(
        "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    )
}

fn parse_guid_str(s: &str) -> NetResult<GUID> {
    let clean = normalize_guid_str(s).replace('-', "");
    if clean.len() != 32 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(NetError::InvalidInput(format!("invalid interface GUID: {s}")));
    }
    let data1 = u32::from_str_radix(&clean[0..8], 16).map_err(|e| NetError::InvalidInput(e.to_string()))?;
    let data2 = u16::from_str_radix(&clean[8..12], 16).map_err(|e| NetError::InvalidInput(e.to_string()))?;
    let data3 = u16::from_str_radix(&clean[12..16], 16).map_err(|e| NetError::InvalidInput(e.to_string()))?;
    let mut data4 = [0u8; 8];
    for i in 0..8 {
        data4[i] = u8::from_str_radix(&clean[16 + i * 2..18 + i * 2], 16)
            .map_err(|e| NetError::InvalidInput(e.to_string()))?;
    }
    Ok(GUID::from_values(data1, data2, data3, data4))
}

fn utf16_array_to_string(arr: &[u16]) -> String {
    let len = arr.iter().position(|&c| c == 0).unwrap_or(arr.len());
    String::from_utf16_lossy(&arr[..len])
}

fn dot11_ssid_to_string(ssid: &DOT11_SSID) -> String {
    let len = (ssid.uSSIDLength as usize).min(ssid.ucSSID.len());
    String::from_utf8_lossy(&ssid.ucSSID[..len]).into_owned()
}

fn interface_state_label(state: WLAN_INTERFACE_STATE) -> &'static str {
    if state == wlan_interface_state_not_ready {
        "not_ready"
    } else if state == wlan_interface_state_connected {
        "connected"
    } else if state == wlan_interface_state_ad_hoc_network_formed {
        "ad_hoc_formed"
    } else if state == wlan_interface_state_disconnecting {
        "disconnecting"
    } else if state == wlan_interface_state_disconnected {
        "disconnected"
    } else if state == wlan_interface_state_associating {
        "associating"
    } else if state == wlan_interface_state_discovering {
        "discovering"
    } else if state == wlan_interface_state_authenticating {
        "authenticating"
    } else {
        "unknown"
    }
}

fn bss_type_label(t: DOT11_BSS_TYPE) -> &'static str {
    if t == dot11_BSS_type_infrastructure {
        "Infrastructure"
    } else if t == dot11_BSS_type_independent {
        "Independent"
    } else if t == dot11_BSS_type_any {
        "Any"
    } else {
        "Unknown"
    }
}

fn phy_type_label(p: DOT11_PHY_TYPE) -> &'static str {
    if p == dot11_phy_type_fhss {
        "FHSS (802.11)"
    } else if p == dot11_phy_type_dsss {
        "DSSS (802.11)"
    } else if p == dot11_phy_type_irbaseband {
        "IR Baseband"
    } else if p == dot11_phy_type_ofdm {
        "OFDM (802.11a)"
    } else if p == dot11_phy_type_hrdsss {
        "HRDSSS (802.11b)"
    } else if p == dot11_phy_type_erp {
        "ERP (802.11g)"
    } else if p == dot11_phy_type_ht {
        "HT (802.11n)"
    } else if p == dot11_phy_type_vht {
        "VHT (802.11ac)"
    } else if p == dot11_phy_type_dmg {
        "DMG (802.11ad)"
    } else if p == dot11_phy_type_he {
        "HE (802.11ax)"
    } else if p == dot11_phy_type_eht {
        "EHT (802.11be)"
    } else {
        "Unknown"
    }
}

fn auth_algo_label(a: DOT11_AUTH_ALGORITHM) -> String {
    if a == DOT11_AUTH_ALGO_80211_OPEN {
        "Open".to_string()
    } else if a == DOT11_AUTH_ALGO_80211_SHARED_KEY {
        "Shared Key (WEP)".to_string()
    } else if a == DOT11_AUTH_ALGO_WPA {
        "WPA-Enterprise".to_string()
    } else if a == DOT11_AUTH_ALGO_WPA_PSK {
        "WPA-PSK".to_string()
    } else if a == DOT11_AUTH_ALGO_WPA_NONE {
        "WPA-None".to_string()
    } else if a == DOT11_AUTH_ALGO_RSNA {
        "WPA2-Enterprise".to_string()
    } else if a == DOT11_AUTH_ALGO_RSNA_PSK {
        "WPA2-PSK".to_string()
    } else if a == DOT11_AUTH_ALGO_WPA3 || a == DOT11_AUTH_ALGO_WPA3_ENT {
        "WPA3-Enterprise".to_string()
    } else if a == DOT11_AUTH_ALGO_WPA3_SAE {
        "WPA3-SAE".to_string()
    } else if a == DOT11_AUTH_ALGO_OWE {
        "OWE".to_string()
    } else {
        format!("Auth({})", a.0)
    }
}

fn cipher_algo_label(c: DOT11_CIPHER_ALGORITHM) -> String {
    if c == DOT11_CIPHER_ALGO_NONE {
        "None".to_string()
    } else if c == DOT11_CIPHER_ALGO_WEP40 {
        "WEP-40".to_string()
    } else if c == DOT11_CIPHER_ALGO_TKIP {
        "TKIP".to_string()
    } else if c == DOT11_CIPHER_ALGO_CCMP {
        "CCMP-128".to_string()
    } else if c == DOT11_CIPHER_ALGO_WEP104 {
        "WEP-104".to_string()
    } else if c == DOT11_CIPHER_ALGO_BIP {
        "BIP-CMAC-128".to_string()
    } else if c == DOT11_CIPHER_ALGO_GCMP {
        "GCMP-128".to_string()
    } else if c == DOT11_CIPHER_ALGO_GCMP_256 {
        "GCMP-256".to_string()
    } else if c == DOT11_CIPHER_ALGO_CCMP_256 {
        "CCMP-256".to_string()
    } else if c == DOT11_CIPHER_ALGO_BIP_GMAC_128 {
        "BIP-GMAC-128".to_string()
    } else if c == DOT11_CIPHER_ALGO_BIP_GMAC_256 {
        "BIP-GMAC-256".to_string()
    } else if c == DOT11_CIPHER_ALGO_BIP_CMAC_256 {
        "BIP-CMAC-256".to_string()
    } else if c == DOT11_CIPHER_ALGO_WEP {
        "WEP".to_string()
    } else {
        format!("Cipher({})", c.0)
    }
}

#[derive(Debug, Default)]
pub struct Win32WlanBackend;

/// # Safety
/// `list_ptr` must be non-null, aligned, and point to a `WLAN_INTERFACE_INFO_LIST` buffer
/// holding `dwNumberOfItems` contiguous initialized `WLAN_INTERFACE_INFO` entries.
unsafe fn parse_interface_list(list_ptr: *const WLAN_INTERFACE_INFO_LIST) -> Vec<(GUID, WlanInterfaceInfo)> {
    // SAFETY: Caller guarantees `list_ptr` points to a readable `WLAN_INTERFACE_INFO_LIST` header.
    let count_ptr = unsafe { &raw const (*list_ptr).dwNumberOfItems };
    // SAFETY: `count_ptr` points to an initialized `u32` field inside the valid header.
    let count = unsafe { count_ptr.read() } as usize;
    if count == 0 {
        return Vec::new();
    }
    // SAFETY: `list_ptr` is a valid header allocation containing trailing `InterfaceInfo` entries.
    let info_ptr = unsafe { &raw const (*list_ptr).InterfaceInfo }.cast::<WLAN_INTERFACE_INFO>();
    // SAFETY: Caller guarantees `dwNumberOfItems` contiguous initialized `WLAN_INTERFACE_INFO` entries starting at `info_ptr`.
    let slice = unsafe { std::slice::from_raw_parts(info_ptr, count) };
    let mut out = Vec::with_capacity(count);
    for info in slice {
        let guid = info.InterfaceGuid;
        out.push((
            guid,
            WlanInterfaceInfo {
                guid: guid_to_string(&guid),
                description: utf16_array_to_string(&info.strInterfaceDescription),
                state: interface_state_label(info.isState).to_string(),
                mac_address: None,
            },
        ));
    }
    out
}

/// # Safety
/// `raw` must be non-null, aligned, and point to a `WLAN_BSS_LIST` allocation of at least `dwTotalSize` bytes.
unsafe fn parse_bss_list(raw: *const WLAN_BSS_LIST, iface: &WlanInterfaceInfo, records: &mut Vec<WlanBssRecord>) {
    // SAFETY: Caller guarantees `raw` points to a readable `WLAN_BSS_LIST` header.
    let total_size_ptr = unsafe { &raw const (*raw).dwTotalSize };
    // SAFETY: `total_size_ptr` points to an initialized `u32` inside the valid header.
    let total_size = unsafe { total_size_ptr.read() } as usize;
    // SAFETY: Caller guarantees `raw` points to a readable `WLAN_BSS_LIST` header.
    let count_ptr = unsafe { &raw const (*raw).dwNumberOfItems };
    // SAFETY: `count_ptr` points to an initialized `u32` inside the valid header.
    let count = unsafe { count_ptr.read() } as usize;
    let entries_off = std::mem::offset_of!(WLAN_BSS_LIST, wlanBssEntries);
    if total_size < entries_off || count == 0 {
        return;
    }
    // SAFETY: `total_size >= entries_off` guarantees `wlanBssEntries` offset lies within `raw`.
    let entries_base = unsafe { &raw const (*raw).wlanBssEntries }.cast::<WLAN_BSS_ENTRY>();

    for i in 0..count {
        let Some(entry_off_from_list) = i
            .checked_mul(size_of::<WLAN_BSS_ENTRY>())
            .and_then(|off| entries_off.checked_add(off))
        else {
            break;
        };
        let Some(entry_end) = entry_off_from_list.checked_add(size_of::<WLAN_BSS_ENTRY>()) else {
            break;
        };
        if entry_end > total_size {
            break;
        }
        // SAFETY: `entries_off + (i + 1) * size_of::<WLAN_BSS_ENTRY>() <= total_size` proves `entries_base.add(i)` and the full `WLAN_BSS_ENTRY` lie in-bounds.
        let entry_ptr = unsafe { entries_base.add(i) };
        // SAFETY: `entry_ptr` is aligned and `[entry_off_from_list, entry_end)` lies inside `raw`'s `dwTotalSize` allocation.
        let entry = unsafe { &*entry_ptr };

        let ie_off = entry.ulIeOffset as usize;
        let ie_size = entry.ulIeSize as usize;
        let raw_ies = if ie_size > 0 && ie_off >= size_of::<WLAN_BSS_ENTRY>() {
            if let Some(ie_end) = entry_off_from_list
                .checked_add(ie_off)
                .and_then(|start| start.checked_add(ie_size))
                && ie_end <= total_size
            {
                // SAFETY: `entry_ptr` preserves full `raw` provenance and `entry_off_from_list + ulIeOffset + ulIeSize <= total_size` proves `ie_ptr` is in-bounds.
                let ie_ptr = unsafe { entry_ptr.cast::<u8>().add(ie_off) };
                // SAFETY: `ie_ptr`..`ie_ptr + ie_size` lies inside `raw`'s `dwTotalSize` allocation.
                unsafe { std::slice::from_raw_parts(ie_ptr, ie_size) }.to_vec()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let rate_len = (entry.wlanRateSet.uRateSetLength as usize).min(entry.wlanRateSet.usRateSet.len());
        let rate_set_kbps: Vec<u32> = entry.wlanRateSet.usRateSet[..rate_len]
            .iter()
            .map(|&r| u32::from(r & 0x7FFF) * 500)
            .collect();

        records.push(WlanBssRecord {
            interface_guid: iface.guid.clone(),
            interface_name: iface.description.clone(),
            ssid: dot11_ssid_to_string(&entry.dot11Ssid),
            bssid: MacAddr::new(entry.dot11Bssid),
            bss_type: bss_type_label(entry.dot11BssType).to_string(),
            phy_type: phy_type_label(entry.dot11BssPhyType).to_string(),
            rssi_dbm: entry.lRssi,
            signal_pct: entry.uLinkQuality,
            in_reg_domain: entry.bInRegDomain,
            beacon_period_tu: entry.usBeaconPeriod,
            capability_info: entry.usCapabilityInformation,
            center_freq_khz: entry.ulChCenterFrequency,
            rate_set_kbps,
            raw_ies,
        });
    }
}

/// # Safety
/// `list_ptr` must be non-null, aligned, and point to a `WLAN_AVAILABLE_NETWORK_LIST` buffer
/// holding `dwNumberOfItems` contiguous initialized `WLAN_AVAILABLE_NETWORK` entries.
unsafe fn parse_available_network_list(
    list_ptr: *const WLAN_AVAILABLE_NETWORK_LIST,
    iface: &WlanInterfaceInfo,
    now: DateTime<Utc>,
    out: &mut Vec<WlanAvailableNetwork>,
) {
    // SAFETY: Caller guarantees `list_ptr` points to a readable `WLAN_AVAILABLE_NETWORK_LIST` header.
    let count_ptr = unsafe { &raw const (*list_ptr).dwNumberOfItems };
    // SAFETY: `count_ptr` points to an initialized `u32` inside the valid header.
    let count = unsafe { count_ptr.read() } as usize;
    if count == 0 {
        return;
    }
    // SAFETY: `list_ptr` is a valid header allocation containing trailing `Network` entries.
    let nets_ptr = unsafe { &raw const (*list_ptr).Network }.cast::<WLAN_AVAILABLE_NETWORK>();
    // SAFETY: Caller guarantees `dwNumberOfItems` contiguous initialized `WLAN_AVAILABLE_NETWORK` entries starting at `nets_ptr`.
    let nets = unsafe { std::slice::from_raw_parts(nets_ptr, count) };

    for n in nets {
        let phy_cnt = (n.uNumberOfPhyTypes as usize).min(n.dot11PhyTypes.len());
        let phy_types = n.dot11PhyTypes[..phy_cnt]
            .iter()
            .map(|&p| phy_type_label(p).to_string())
            .collect();

        out.push(WlanAvailableNetwork {
            interface_guid: iface.guid.clone(),
            interface_name: iface.description.clone(),
            profile_name: utf16_array_to_string(&n.strProfileName),
            ssid: dot11_ssid_to_string(&n.dot11Ssid),
            bss_type: bss_type_label(n.dot11BssType).to_string(),
            number_of_bssids: n.uNumberOfBssids,
            connectable: n.bNetworkConnectable.as_bool(),
            not_connectable_reason: n.wlanNotConnectableReason,
            phy_types,
            signal_quality_pct: n.wlanSignalQuality,
            security_enabled: n.bSecurityEnabled.as_bool(),
            default_auth_algo: auth_algo_label(n.dot11DefaultAuthAlgorithm),
            default_cipher_algo: cipher_algo_label(n.dot11DefaultCipherAlgorithm),
            connected: (n.dwFlags & WLAN_AVAILABLE_NETWORK_CONNECTED) != 0,
            has_profile: (n.dwFlags & WLAN_AVAILABLE_NETWORK_HAS_PROFILE) != 0,
            detected_at: now,
        });
    }
}

/// # Safety
/// `list_ptr` must be non-null, aligned, and point to a `WLAN_PROFILE_INFO_LIST` buffer
/// holding `dwNumberOfItems` contiguous initialized `WLAN_PROFILE_INFO` entries.
unsafe fn parse_profile_list_entries(list_ptr: *const WLAN_PROFILE_INFO_LIST) -> Vec<(String, u32)> {
    // SAFETY: Caller guarantees `list_ptr` points to a readable `WLAN_PROFILE_INFO_LIST` header.
    let count_ptr = unsafe { &raw const (*list_ptr).dwNumberOfItems };
    // SAFETY: `count_ptr` points to an initialized `u32` inside the valid header.
    let count = unsafe { count_ptr.read() } as usize;
    if count == 0 {
        return Vec::new();
    }
    // SAFETY: `list_ptr` is a valid header allocation containing trailing `ProfileInfo` entries.
    let items_ptr = unsafe { &raw const (*list_ptr).ProfileInfo }.cast::<WLAN_PROFILE_INFO>();
    // SAFETY: Caller guarantees `dwNumberOfItems` contiguous initialized `WLAN_PROFILE_INFO` entries starting at `items_ptr`.
    let items = unsafe { std::slice::from_raw_parts(items_ptr, count) };
    items
        .iter()
        .map(|pinfo| (utf16_array_to_string(&pinfo.strProfileName), pinfo.dwFlags))
        .collect()
}

/// # Safety
/// `raw` must be non-null, aligned, and point to a `WLAN_HOSTED_NETWORK_STATUS` buffer
/// holding `dwNumberOfPeers` contiguous initialized `WLAN_HOSTED_NETWORK_PEER_STATE` entries.
unsafe fn parse_hosted_network_status(
    raw: *const WLAN_HOSTED_NETWORK_STATUS,
    ssid: Option<String>,
    max_peers: u32,
) -> HostedNetworkStatus {
    // SAFETY: Caller guarantees `raw` points to a readable `WLAN_HOSTED_NETWORK_STATUS` header.
    let hosted_state_ptr = unsafe { &raw const (*raw).HostedNetworkState };
    // SAFETY: `hosted_state_ptr` points to an initialized field in `raw`.
    let hosted_state = unsafe { hosted_state_ptr.read() };
    // SAFETY: Caller guarantees `raw` points to a readable `WLAN_HOSTED_NETWORK_STATUS` header.
    let ip_device_id_ptr = unsafe { &raw const (*raw).IPDeviceID };
    // SAFETY: `ip_device_id_ptr` points to an initialized field in `raw`.
    let ip_device_id = unsafe { ip_device_id_ptr.read() };
    // SAFETY: Caller guarantees `raw` points to a readable `WLAN_HOSTED_NETWORK_STATUS` header.
    let bssid_bytes_ptr = unsafe { &raw const (*raw).wlanHostedNetworkBSSID };
    // SAFETY: `bssid_bytes_ptr` points to an initialized field in `raw`.
    let bssid_bytes = unsafe { bssid_bytes_ptr.read() };
    // SAFETY: Caller guarantees `raw` points to a readable `WLAN_HOSTED_NETWORK_STATUS` header.
    let phy_type_ptr = unsafe { &raw const (*raw).dot11PhyType };
    // SAFETY: `phy_type_ptr` points to an initialized field in `raw`.
    let phy_type = unsafe { phy_type_ptr.read() };
    // SAFETY: Caller guarantees `raw` points to a readable `WLAN_HOSTED_NETWORK_STATUS` header.
    let channel_freq_ptr = unsafe { &raw const (*raw).ulChannelFrequency };
    // SAFETY: `channel_freq_ptr` points to an initialized field in `raw`.
    let channel_freq_khz = unsafe { channel_freq_ptr.read() };
    // SAFETY: Caller guarantees `raw` points to a readable `WLAN_HOSTED_NETWORK_STATUS` header.
    let active_peers_ptr = unsafe { &raw const (*raw).dwNumberOfPeers };
    // SAFETY: `active_peers_ptr` points to an initialized field in `raw`.
    let active_peers = unsafe { active_peers_ptr.read() };

    let state_str = if hosted_state == wlan_hosted_network_active {
        "Active"
    } else if hosted_state == wlan_hosted_network_idle {
        "Idle"
    } else {
        "Unavailable"
    };

    let peer_count = active_peers as usize;
    let peers_slice = if peer_count == 0 {
        &[]
    } else {
        // SAFETY: `addr_of!((*raw).PeerList)` projects the trailing flexible array without creating `&WLAN_HOSTED_NETWORK_STATUS`.
        let peers_ptr = unsafe { ptr::addr_of!((*raw).PeerList) }.cast::<WLAN_HOSTED_NETWORK_PEER_STATE>();
        // SAFETY: Caller guarantees `dwNumberOfPeers` contiguous initialized `WLAN_HOSTED_NETWORK_PEER_STATE` entries starting at `peers_ptr`.
        unsafe { std::slice::from_raw_parts(peers_ptr, peer_count) }
    };
    let peers = peers_slice
        .iter()
        .map(|p| HostedNetworkPeer {
            mac_address: MacAddr::new(p.PeerMacAddress),
            auth_state: if p.PeerAuthState == wlan_hosted_network_peer_state_authenticated {
                "Authenticated".to_string()
            } else {
                "Invalid".to_string()
            },
        })
        .collect();

    let bssid = if bssid_bytes == [0; 6] {
        None
    } else {
        Some(MacAddr::new(bssid_bytes))
    };

    let adapter_guid = if ip_device_id == GUID::zeroed() {
        None
    } else {
        Some(guid_to_string(&ip_device_id))
    };

    let _ = channel_from_freq_khz(channel_freq_khz);

    HostedNetworkStatus {
        state: state_str.to_string(),
        adapter_guid,
        bssid,
        ssid,
        max_peers,
        active_peers,
        phy_type: Some(phy_type_label(phy_type).to_string()),
        channel_freq_khz: (channel_freq_khz > 0).then_some(channel_freq_khz),
        peers,
    }
}

impl Win32WlanBackend {
    pub fn new() -> Self {
        Self
    }

    fn enum_interfaces_raw(&self, client: &WlanClient) -> NetResult<Vec<(GUID, WlanInterfaceInfo)>> {
        let mut ptr: *mut WLAN_INTERFACE_INFO_LIST = null_mut();
        // SAFETY: `client.handle()` is a valid WLAN client handle and `ptr` is a stack output pointer.
        let rc = unsafe { WlanEnumInterfaces(client.handle(), None, &raw mut ptr) };
        if rc != ERROR_SUCCESS.0 {
            return Err(map_wlan_error(rc, "WlanEnumInterfaces"));
        }
        let Some(mem) = WlanMem::from_raw(ptr) else {
            return Ok(Vec::new());
        };
        // SAFETY: `mem.as_ptr()` is non-null and `WlanEnumInterfaces` allocates `dwNumberOfItems` contiguous `WLAN_INTERFACE_INFO` entries valid until `mem` drops.
        Ok(unsafe { parse_interface_list(mem.as_ptr()) })
    }
}

impl WlanBackend for Win32WlanBackend {
    fn list_interfaces(&self) -> NetResult<Vec<WlanInterfaceInfo>> {
        let client = WlanClient::open()?;
        let items = self.enum_interfaces_raw(&client)?;
        if items.is_empty() {
            return Err(NetError::HardwareNotFound(
                "no wireless LAN interfaces found".to_string(),
            ));
        }
        Ok(items.into_iter().map(|(_, info)| info).collect())
    }

    fn scan_and_list_bss(&self, trigger_scan: bool) -> NetResult<Vec<WlanBssRecord>> {
        let client = WlanClient::open()?;
        let interfaces = self.enum_interfaces_raw(&client)?;
        if interfaces.is_empty() {
            return Err(NetError::HardwareNotFound(
                "no wireless LAN interfaces found".to_string(),
            ));
        }

        let mut records = Vec::new();
        for (guid, iface) in interfaces {
            if trigger_scan {
                // SAFETY: `client.handle()` is a live WLAN handle and `guid` references an enumerated wireless adapter.
                let scan_rc = unsafe { WlanScan(client.handle(), &raw const guid, None, None, None) };
                if scan_rc != ERROR_SUCCESS.0 && scan_rc != ERROR_BUSY.0 {
                    // Best-effort scan; return permission denied immediately if blocked by OS/Location.
                    if scan_rc == ERROR_ACCESS_DENIED.0 {
                        return Err(map_wlan_error(scan_rc, "WlanScan"));
                    }
                }
            }

            let mut bss_ptr: *mut WLAN_BSS_LIST = null_mut();
            // SAFETY: `client.handle()` and `guid` are valid, and `bss_ptr` receives the OS-allocated `WLAN_BSS_LIST`.
            let rc = unsafe {
                WlanGetNetworkBssList(
                    client.handle(),
                    &raw const guid,
                    None,
                    dot11_BSS_type_any,
                    false,
                    None,
                    &raw mut bss_ptr,
                )
            };
            if rc != ERROR_SUCCESS.0 {
                return Err(map_wlan_error(rc, "WlanGetNetworkBssList"));
            }
            let Some(mem) = WlanMem::from_raw(bss_ptr) else {
                continue;
            };
            let raw: *const WLAN_BSS_LIST = mem.as_ptr();
            // SAFETY: `raw` is non-null and points to the `WLAN_BSS_LIST` allocation owned by `mem`.
            unsafe { parse_bss_list(raw, &iface, &mut records) };
        }

        Ok(records)
    }

    fn list_available_networks(&self, trigger_scan: bool) -> NetResult<Vec<WlanAvailableNetwork>> {
        let client = WlanClient::open()?;
        let interfaces = self.enum_interfaces_raw(&client)?;
        if interfaces.is_empty() {
            return Err(NetError::HardwareNotFound(
                "no wireless LAN interfaces found".to_string(),
            ));
        }

        let now = Utc::now();
        let mut out = Vec::new();
        let flags = WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_ADHOC_PROFILES
            | WLAN_AVAILABLE_NETWORK_INCLUDE_ALL_MANUAL_HIDDEN_PROFILES;

        for (guid, iface) in interfaces {
            if trigger_scan {
                // SAFETY: `client.handle()` is a live WLAN handle and `guid` references an enumerated wireless adapter.
                let scan_rc = unsafe { WlanScan(client.handle(), &raw const guid, None, None, None) };
                if scan_rc == ERROR_ACCESS_DENIED.0 {
                    return Err(map_wlan_error(scan_rc, "WlanScan"));
                }
            }

            let mut net_ptr: *mut WLAN_AVAILABLE_NETWORK_LIST = null_mut();
            // SAFETY: `client.handle()` and `guid` are valid and `net_ptr` receives the OS-allocated network list.
            let rc =
                unsafe { WlanGetAvailableNetworkList(client.handle(), &raw const guid, flags, None, &raw mut net_ptr) };
            if rc != ERROR_SUCCESS.0 {
                return Err(map_wlan_error(rc, "WlanGetAvailableNetworkList"));
            }
            let Some(mem) = WlanMem::from_raw(net_ptr) else {
                continue;
            };
            // SAFETY: `mem.as_ptr()` is non-null and `WlanGetAvailableNetworkList` allocates `dwNumberOfItems` contiguous `WLAN_AVAILABLE_NETWORK` entries valid until `mem` drops.
            unsafe { parse_available_network_list(mem.as_ptr(), &iface, now, &mut out) };
        }

        Ok(out)
    }

    fn current_connections(&self) -> NetResult<Vec<WlanConnectionRecord>> {
        let client = WlanClient::open()?;
        let interfaces = self.enum_interfaces_raw(&client)?;
        if interfaces.is_empty() {
            return Err(NetError::HardwareNotFound(
                "no wireless LAN interfaces found".to_string(),
            ));
        }

        let mut out = Vec::new();
        for (guid, iface) in interfaces {
            let mut size = 0u32;
            let mut data_ptr: *mut c_void = null_mut();
            // SAFETY: `client.handle()` and `guid` are valid; `size` and `data_ptr` are valid stack output pointers.
            let rc = unsafe {
                WlanQueryInterface(
                    client.handle(),
                    &raw const guid,
                    wlan_intf_opcode_current_connection,
                    None,
                    &raw mut size,
                    &raw mut data_ptr,
                    None,
                )
            };
            if rc == ERROR_INVALID_STATE.0 {
                // Adapter disconnected; not a fatal error.
                continue;
            }
            if rc != ERROR_SUCCESS.0 {
                return Err(map_wlan_error(rc, "WlanQueryInterface(current_connection)"));
            }
            let Some(mem) = WlanMem::from_raw(data_ptr.cast::<WLAN_CONNECTION_ATTRIBUTES>()) else {
                continue;
            };
            if (size as usize) < size_of::<WLAN_CONNECTION_ATTRIBUTES>() {
                continue;
            }
            // SAFETY: `mem.as_ptr()` is non-null and `size` was verified >= `size_of::<WLAN_CONNECTION_ATTRIBUTES>()`.
            let attrs = unsafe { &*mem.as_ptr() };

            let mut ch_size = 0u32;
            let mut ch_ptr: *mut c_void = null_mut();
            // SAFETY: `client.handle()` and `guid` are valid; `ch_size` and `ch_ptr` are stack output pointers.
            let channel = if unsafe {
                WlanQueryInterface(
                    client.handle(),
                    &raw const guid,
                    wlan_intf_opcode_channel_number,
                    None,
                    &raw mut ch_size,
                    &raw mut ch_ptr,
                    None,
                )
            } == ERROR_SUCCESS.0
            {
                WlanMem::from_raw(ch_ptr.cast::<u32>())
                    .filter(|_| (ch_size as usize) >= size_of::<u32>())
                    // SAFETY: `m.as_ptr()` is non-null and `ch_size` was checked >= `size_of::<u32>()`.
                    .map(|m| unsafe { *m.as_ptr() })
                    .unwrap_or(0)
            } else {
                0
            };

            let mut rssi_size = 0u32;
            let mut rssi_ptr: *mut c_void = null_mut();
            // SAFETY: `client.handle()` and `guid` are valid; `rssi_size` and `rssi_ptr` are stack output pointers.
            let rssi_dbm = if unsafe {
                WlanQueryInterface(
                    client.handle(),
                    &raw const guid,
                    wlan_intf_opcode_rssi,
                    None,
                    &raw mut rssi_size,
                    &raw mut rssi_ptr,
                    None,
                )
            } == ERROR_SUCCESS.0
            {
                WlanMem::from_raw(rssi_ptr.cast::<i32>())
                    .filter(|_| (rssi_size as usize) >= size_of::<i32>())
                    // SAFETY: `m.as_ptr()` is non-null and `rssi_size` was checked >= `size_of::<i32>()`.
                    .map(|m| unsafe { *m.as_ptr() })
            } else {
                None
            };

            let mut stat_size = 0u32;
            let mut stat_ptr: *mut c_void = null_mut();
            // SAFETY: `client.handle()` and `guid` are valid; `stat_size` and `stat_ptr` are stack output pointers.
            let (tx_packets, rx_packets) = if unsafe {
                WlanQueryInterface(
                    client.handle(),
                    &raw const guid,
                    wlan_intf_opcode_statistics,
                    None,
                    &raw mut stat_size,
                    &raw mut stat_ptr,
                    None,
                )
            } == ERROR_SUCCESS.0
            {
                WlanMem::from_raw(stat_ptr.cast::<WLAN_STATISTICS>())
                    .filter(|_| (stat_size as usize) >= size_of::<WLAN_STATISTICS>())
                    .map(|m| {
                        // SAFETY: `m.as_ptr()` is non-null and `stat_size` was checked >= `size_of::<WLAN_STATISTICS>()`.
                        let st = unsafe { &*m.as_ptr() };
                        (
                            Some(st.MacUcastCounters.ullTransmittedFrameCount),
                            Some(st.MacUcastCounters.ullReceivedFrameCount),
                        )
                    })
                    .unwrap_or((None, None))
            } else {
                (None, None)
            };

            let mode_label = if attrs.wlanConnectionMode == wlan_connection_mode_profile {
                "Profile"
            } else if attrs.wlanConnectionMode == wlan_connection_mode_temporary_profile {
                "TemporaryProfile"
            } else if attrs.wlanConnectionMode == wlan_connection_mode_discovery_secure {
                "DiscoverySecure"
            } else if attrs.wlanConnectionMode == wlan_connection_mode_discovery_unsecure {
                "DiscoveryUnsecure"
            } else if attrs.wlanConnectionMode == wlan_connection_mode_auto {
                "Auto"
            } else {
                "Unknown"
            };

            let center_freq_mhz = crate::ie_parser::freq_mhz_from_channel(channel, false).unwrap_or(0);

            out.push(WlanConnectionRecord {
                interface_guid: iface.guid,
                interface_name: iface.description,
                state: interface_state_label(attrs.isState).to_string(),
                connection_mode: mode_label.to_string(),
                profile_name: utf16_array_to_string(&attrs.strProfileName),
                ssid: dot11_ssid_to_string(&attrs.wlanAssociationAttributes.dot11Ssid),
                bssid: MacAddr::new(attrs.wlanAssociationAttributes.dot11Bssid),
                bss_type: bss_type_label(attrs.wlanAssociationAttributes.dot11BssType).to_string(),
                phy_type: phy_type_label(attrs.wlanAssociationAttributes.dot11PhyType).to_string(),
                channel,
                center_freq_mhz,
                rx_rate_kbps: attrs.wlanAssociationAttributes.ulRxRate,
                tx_rate_kbps: attrs.wlanAssociationAttributes.ulTxRate,
                signal_quality_pct: attrs.wlanAssociationAttributes.wlanSignalQuality,
                rssi_dbm,
                security_enabled: attrs.wlanSecurityAttributes.bSecurityEnabled.as_bool(),
                one_x_enabled: attrs.wlanSecurityAttributes.bOneXEnabled.as_bool(),
                auth_algo: auth_algo_label(attrs.wlanSecurityAttributes.dot11AuthAlgorithm),
                cipher_algo: cipher_algo_label(attrs.wlanSecurityAttributes.dot11CipherAlgorithm),
                tx_packets,
                rx_packets,
            });
        }

        Ok(out)
    }

    fn list_profiles(&self) -> NetResult<Vec<WlanProfileRecord>> {
        let client = WlanClient::open()?;
        let interfaces = self.enum_interfaces_raw(&client)?;
        if interfaces.is_empty() {
            return Err(NetError::HardwareNotFound(
                "no wireless LAN interfaces found".to_string(),
            ));
        }

        let mut out = Vec::new();
        for (guid, iface) in interfaces {
            let mut list_ptr: *mut WLAN_PROFILE_INFO_LIST = null_mut();
            // SAFETY: `client.handle()` and `guid` are valid; `list_ptr` receives the OS-allocated profile list.
            let rc = unsafe { WlanGetProfileList(client.handle(), &raw const guid, None, &raw mut list_ptr) };
            if rc != ERROR_SUCCESS.0 {
                return Err(map_wlan_error(rc, "WlanGetProfileList"));
            }
            let Some(mem) = WlanMem::from_raw(list_ptr) else {
                continue;
            };
            // SAFETY: `mem.as_ptr()` is non-null and `WlanGetProfileList` allocates `dwNumberOfItems` contiguous `WLAN_PROFILE_INFO` entries valid until `mem` drops.
            let items = unsafe { parse_profile_list_entries(mem.as_ptr()) };

            for (pos, (pname, profile_flags)) in items.into_iter().enumerate() {
                let pname_w = HSTRING::from(pname.as_str());
                let mut xml_ptr = PWSTR::null();
                // STRICT R4: flags initialized to 0 (WLAN_PROFILE_READ_FLAGS), never requesting plaintext keys.
                let mut flags = WLAN_PROFILE_READ_FLAGS;
                // SAFETY: `client.handle()`, `guid`, and `pname_w` are valid; `xml_ptr` and `flags` are valid stack out-pointers.
                let get_rc = unsafe {
                    WlanGetProfile(
                        client.handle(),
                        &raw const guid,
                        &pname_w,
                        None,
                        &raw mut xml_ptr,
                        Some(&raw mut flags),
                        None,
                    )
                };
                if get_rc != ERROR_SUCCESS.0 {
                    continue;
                }
                let xml_guard = WlanPwstr { ptr: xml_ptr };
                let raw_xml = xml_guard.to_string_lossy();
                let sanitized_xml = sanitize_wlan_profile_xml(&raw_xml);

                out.push(WlanProfileRecord {
                    interface_guid: iface.guid.clone(),
                    interface_name: iface.description.clone(),
                    profile_name: pname,
                    flags: profile_flags,
                    position: u32::try_from(pos).unwrap_or(u32::MAX),
                    sanitized_xml,
                });
            }
        }

        Ok(out)
    }

    fn set_profile_position(&self, interface_guid: &str, profile_name: &str, position: u32) -> NetResult<()> {
        let client = WlanClient::open()?;
        let guid = parse_guid_str(interface_guid)?;
        let pname_w = HSTRING::from(profile_name);
        // SAFETY: `client.handle()` is open, `guid` is a valid `GUID`, and `pname_w` is a NUL-terminated UTF-16 `HSTRING`.
        let rc = unsafe { WlanSetProfilePosition(client.handle(), &raw const guid, &pname_w, position, None) };
        if rc != ERROR_SUCCESS.0 {
            return Err(map_wlan_error(rc, "WlanSetProfilePosition"));
        }
        Ok(())
    }

    fn delete_profile(&self, interface_guid: &str, profile_name: &str) -> NetResult<()> {
        let client = WlanClient::open()?;
        let guid = parse_guid_str(interface_guid)?;
        let pname_w = HSTRING::from(profile_name);
        // SAFETY: `client.handle()` is open, `guid` is a valid `GUID`, and `pname_w` is a NUL-terminated UTF-16 `HSTRING`.
        let rc = unsafe { WlanDeleteProfile(client.handle(), &raw const guid, &pname_w, None) };
        if rc != ERROR_SUCCESS.0 {
            return Err(map_wlan_error(rc, "WlanDeleteProfile"));
        }
        Ok(())
    }

    fn set_profile_auto_connect(
        &self,
        interface_guid: &str,
        profile_name: &str,
        auto_connect: bool,
    ) -> NetResult<String> {
        let client = WlanClient::open()?;
        let guid = parse_guid_str(interface_guid)?;
        let pname_w = HSTRING::from(profile_name);

        let mut xml_ptr = PWSTR::null();
        // STRICT R4: flags initialized to 0 (WLAN_PROFILE_READ_FLAGS), never requesting plaintext keys.
        let mut scope_flags = WLAN_PROFILE_READ_FLAGS;
        // SAFETY: `client.handle()`, `guid`, and `pname_w` are valid; `xml_ptr` and `scope_flags` are valid stack out-pointers.
        let rc = unsafe {
            WlanGetProfile(
                client.handle(),
                &raw const guid,
                &pname_w,
                None,
                &raw mut xml_ptr,
                Some(&raw mut scope_flags),
                None,
            )
        };
        if rc != ERROR_SUCCESS.0 {
            return Err(map_wlan_error(rc, "WlanGetProfile"));
        }
        let xml_guard = WlanPwstr { ptr: xml_ptr };
        let transient_xml = xml_guard.to_string_lossy();
        drop(xml_guard);

        let updated_transient =
            wlan_xml::patch_connection_mode_transient_for_set_profile(&transient_xml, auto_connect)?;
        let sanitized = sanitize_wlan_profile_xml(&updated_transient);

        let updated_w = HSTRING::from(updated_transient.as_str());
        let mut reason_code = 0u32;
        // SAFETY: `client.handle()`, `guid`, and `updated_w` are valid, `PCWSTR::null()` passes no user data, and `reason_code` is a valid out-pointer.
        let set_rc = unsafe {
            WlanSetProfile(
                client.handle(),
                &raw const guid,
                scope_flags,
                &updated_w,
                PCWSTR::null(),
                true,
                None,
                &raw mut reason_code,
            )
        };
        drop(updated_transient);

        if set_rc != ERROR_SUCCESS.0 {
            return Err(map_wlan_error_with_reason(set_rc, reason_code, "WlanSetProfile"));
        }

        Ok(sanitized)
    }

    fn hosted_network_status(&self) -> NetResult<HostedNetworkStatus> {
        let client = WlanClient::open()?;
        let mut status_ptr: *mut WLAN_HOSTED_NETWORK_STATUS = null_mut();
        // SAFETY: `client.handle()` is open and `status_ptr` receives the OS-allocated `WLAN_HOSTED_NETWORK_STATUS`.
        let rc = unsafe { WlanHostedNetworkQueryStatus(client.handle(), &raw mut status_ptr, None) };
        if rc != ERROR_SUCCESS.0 {
            return Err(map_wlan_error(rc, "WlanHostedNetworkQueryStatus"));
        }
        let Some(mem) = WlanMem::from_raw(status_ptr) else {
            return Err(NetError::NotSupported(
                "WlanHostedNetworkQueryStatus returned null".to_string(),
            ));
        };
        // Query connection settings (SSID & max peers). Never query secondary key (R4).
        let mut prop_size = 0u32;
        let mut prop_ptr: *mut c_void = null_mut();
        let mut val_type = WLAN_OPCODE_VALUE_TYPE::default();
        // SAFETY: `client.handle()` is open and `prop_size`, `prop_ptr`, `val_type` are valid stack out-pointers.
        let (ssid, max_peers) = if unsafe {
            WlanHostedNetworkQueryProperty(
                client.handle(),
                wlan_hosted_network_opcode_connection_settings,
                &raw mut prop_size,
                &raw mut prop_ptr,
                &raw mut val_type,
                None,
            )
        } == ERROR_SUCCESS.0
        {
            WlanMem::from_raw(prop_ptr.cast::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>())
                .filter(|_| (prop_size as usize) >= size_of::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>())
                .map(|m| {
                    // SAFETY: `m.as_ptr()` is non-null and `prop_size` was checked >= `size_of::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>()`.
                    let cs = unsafe { &*m.as_ptr() };
                    (Some(dot11_ssid_to_string(&cs.hostedNetworkSSID)), cs.dwMaxNumberOfPeers)
                })
                .unwrap_or((None, 0))
        } else {
            (None, 0)
        };

        // SAFETY: `mem.as_ptr()` is non-null and `WlanHostedNetworkQueryStatus` allocates `dwNumberOfPeers` contiguous `WLAN_HOSTED_NETWORK_PEER_STATE` entries valid until `mem` drops.
        Ok(unsafe { parse_hosted_network_status(mem.as_ptr(), ssid, max_peers) })
    }

    fn start_hosted_network(&self, ssid: Option<&str>, max_peers: Option<u32>) -> NetResult<HostedNetworkStatus> {
        let client = WlanClient::open()?;

        if ssid.is_some() || max_peers.is_some() {
            let mut settings = WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS::default();
            let mut prop_size = 0u32;
            let mut prop_ptr: *mut c_void = null_mut();
            let mut val_type = WLAN_OPCODE_VALUE_TYPE::default();
            // SAFETY: `client.handle()` is open and `prop_size`, `prop_ptr`, `val_type` are valid stack out-pointers.
            if unsafe {
                WlanHostedNetworkQueryProperty(
                    client.handle(),
                    wlan_hosted_network_opcode_connection_settings,
                    &raw mut prop_size,
                    &raw mut prop_ptr,
                    &raw mut val_type,
                    None,
                )
            } == ERROR_SUCCESS.0
                && let Some(m) = WlanMem::from_raw(prop_ptr.cast::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>())
                    .filter(|_| (prop_size as usize) >= size_of::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>())
            {
                // SAFETY: `m.as_ptr()` is non-null and `prop_size` was checked >= `size_of::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>()`.
                settings = unsafe { *m.as_ptr() };
            }

            if let Some(s) = ssid {
                let bytes = s.as_bytes();
                if bytes.is_empty() || bytes.len() > 32 {
                    return Err(NetError::InvalidInput(
                        "hosted network SSID must be 1..=32 bytes".to_string(),
                    ));
                }
                settings.hostedNetworkSSID.uSSIDLength = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                settings.hostedNetworkSSID.ucSSID = [0u8; 32];
                settings.hostedNetworkSSID.ucSSID[..bytes.len()].copy_from_slice(bytes);
            }
            if let Some(mp) = max_peers {
                if mp == 0 || mp > 100 {
                    return Err(NetError::InvalidInput(
                        "hosted network max_peers must be 1..=100".to_string(),
                    ));
                }
                settings.dwMaxNumberOfPeers = mp;
            } else if settings.dwMaxNumberOfPeers == 0 {
                settings.dwMaxNumberOfPeers = 10;
            }

            let mut fail_reason = WLAN_HOSTED_NETWORK_REASON::default();
            // SAFETY: `client.handle()` is open, `settings` points to an initialized `WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS` of exact `dwDataSize`, and `fail_reason` is a valid out-pointer.
            let prop_rc = unsafe {
                WlanHostedNetworkSetProperty(
                    client.handle(),
                    wlan_hosted_network_opcode_connection_settings,
                    u32::try_from(size_of::<WLAN_HOSTED_NETWORK_CONNECTION_SETTINGS>()).unwrap_or(u32::MAX),
                    (&raw const settings).cast::<c_void>(),
                    Some(&raw mut fail_reason),
                    None,
                )
            };
            if prop_rc != ERROR_SUCCESS.0 {
                return Err(map_hosted_reason(prop_rc, fail_reason, "WlanHostedNetworkSetProperty"));
            }
        }

        let mut init_reason = WLAN_HOSTED_NETWORK_REASON::default();
        // SAFETY: `client.handle()` is open and `init_reason` is a valid stack output pointer.
        let init_rc = unsafe { WlanHostedNetworkInitSettings(client.handle(), Some(&raw mut init_reason), None) };
        if init_rc != ERROR_SUCCESS.0 {
            return Err(map_hosted_reason(init_rc, init_reason, "WlanHostedNetworkInitSettings"));
        }

        let mut start_reason = WLAN_HOSTED_NETWORK_REASON::default();
        // SAFETY: `client.handle()` is open and `start_reason` is a valid stack output pointer.
        let start_rc = unsafe { WlanHostedNetworkStartUsing(client.handle(), Some(&raw mut start_reason), None) };
        if start_rc != ERROR_SUCCESS.0 {
            return Err(map_hosted_reason(start_rc, start_reason, "WlanHostedNetworkStartUsing"));
        }

        self.hosted_network_status()
    }

    fn stop_hosted_network(&self, force: bool) -> NetResult<HostedNetworkStatus> {
        let client = WlanClient::open()?;
        let mut reason = WLAN_HOSTED_NETWORK_REASON::default();
        let rc = if force {
            // SAFETY: `client.handle()` is open and `reason` is a valid stack output pointer.
            unsafe { WlanHostedNetworkForceStop(client.handle(), Some(&raw mut reason), None) }
        } else {
            // SAFETY: `client.handle()` is open and `reason` is a valid stack output pointer.
            unsafe { WlanHostedNetworkStopUsing(client.handle(), Some(&raw mut reason), None) }
        };
        if rc != ERROR_SUCCESS.0 {
            return Err(map_hosted_reason(rc, reason, "WlanHostedNetworkStopUsing"));
        }
        self.hosted_network_status()
    }
}

fn map_hosted_reason(code: u32, reason: WLAN_HOSTED_NETWORK_REASON, context: &str) -> NetError {
    if reason == wlan_hosted_network_reason_elevation_required {
        return NetError::PermissionDenied(format!("{context}: elevation required for hosted network"));
    }
    if reason == wlan_hosted_network_reason_gp_denied {
        return NetError::PermissionDenied(format!("{context}: hosted network blocked by Group Policy"));
    }
    if reason == wlan_hosted_network_reason_service_unavailable {
        return NetError::DriverUnavailable(format!("{context}: hosted network service unavailable"));
    }
    if reason != wlan_hosted_network_reason_success {
        let base = map_wlan_error(code, context);
        return match base {
            NetError::Internal(m) => NetError::NotSupported(format!("{m} (hosted_reason={})", reason.0)),
            other => other,
        };
    }
    map_wlan_error(code, context)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_win32_wlan_error_mapping() {
        assert!(matches!(
            map_wlan_error(ERROR_ACCESS_DENIED.0, "test"),
            NetError::PermissionDenied(_)
        ));
        assert!(matches!(
            map_wlan_error(ERROR_SERVICE_NOT_ACTIVE.0, "test"),
            NetError::DriverUnavailable(_)
        ));
        assert!(matches!(
            map_wlan_error(ERROR_SERVICE_DOES_NOT_EXIST.0, "test"),
            NetError::DriverUnavailable(_)
        ));
        assert!(matches!(
            map_wlan_error(ERROR_NOT_FOUND.0, "test"),
            NetError::HardwareNotFound(_)
        ));
        assert!(matches!(
            map_wlan_error(ERROR_DEVICE_NOT_CONNECTED.0, "test"),
            NetError::HardwareNotFound(_)
        ));
        assert!(matches!(
            map_wlan_error(ERROR_NOT_SUPPORTED.0, "test"),
            NetError::NotSupported(_)
        ));
        assert!(matches!(
            map_wlan_error(ERROR_MEDIA_OFFLINE.0, "test"),
            NetError::NetworkUnavailable(_)
        ));
        assert!(matches!(
            map_wlan_error(ERROR_BAD_PROFILE.0, "test"),
            NetError::InvalidInput(_)
        ));
    }

    #[test]
    fn test_r4_wlan_profile_read_flags_zero() {
        assert_eq!(WLAN_PROFILE_READ_FLAGS, 0);
        assert_eq!(WLAN_PROFILE_READ_FLAGS & net2rust_core::FORBIDDEN_WLAN_PROFILE_FLAG, 0);
    }

    #[test]
    fn test_parse_wlan_lists_zero_and_multi_item_provenance() {
        #[repr(C)]
        struct TwoInterfaces {
            count: u32,
            index: u32,
            items: [WLAN_INTERFACE_INFO; 2],
        }
        assert_eq!(
            std::mem::offset_of!(TwoInterfaces, items),
            std::mem::offset_of!(WLAN_INTERFACE_INFO_LIST, InterfaceInfo)
        );
        let empty_ifaces = WLAN_INTERFACE_INFO_LIST::default();
        // SAFETY: `&raw const empty_ifaces` points to an initialized `WLAN_INTERFACE_INFO_LIST` with `dwNumberOfItems == 0`.
        assert!(unsafe { parse_interface_list(&raw const empty_ifaces) }.is_empty());

        let mut i1 = WLAN_INTERFACE_INFO {
            InterfaceGuid: GUID::from_u128(1),
            isState: wlan_interface_state_connected,
            ..Default::default()
        };
        i1.strInterfaceDescription[0] = b'A' as u16;
        let mut i2 = WLAN_INTERFACE_INFO {
            InterfaceGuid: GUID::from_u128(2),
            isState: wlan_interface_state_disconnected,
            ..Default::default()
        };
        i2.strInterfaceDescription[0] = b'B' as u16;
        let two_ifaces = TwoInterfaces {
            count: 2,
            index: 0,
            items: [i1, i2],
        };
        // SAFETY: `&raw const two_ifaces` preserves full provenance across both `WLAN_INTERFACE_INFO` entries.
        let parsed_ifaces = unsafe { parse_interface_list((&raw const two_ifaces).cast::<WLAN_INTERFACE_INFO_LIST>()) };
        assert_eq!(parsed_ifaces.len(), 2);
        assert_eq!(parsed_ifaces[0].1.description, "A");
        assert_eq!(parsed_ifaces[1].1.description, "B");

        #[repr(C)]
        struct TwoAvail {
            count: u32,
            index: u32,
            items: [WLAN_AVAILABLE_NETWORK; 2],
        }
        assert_eq!(
            std::mem::offset_of!(TwoAvail, items),
            std::mem::offset_of!(WLAN_AVAILABLE_NETWORK_LIST, Network)
        );
        let iface = parsed_ifaces[0].1.clone();
        let now = Utc::now();
        let mut n1 = WLAN_AVAILABLE_NETWORK {
            wlanSignalQuality: 80,
            dwFlags: WLAN_AVAILABLE_NETWORK_CONNECTED,
            ..Default::default()
        };
        n1.strProfileName[0] = b'X' as u16;
        let mut n2 = WLAN_AVAILABLE_NETWORK {
            wlanSignalQuality: 45,
            ..Default::default()
        };
        n2.strProfileName[0] = b'Y' as u16;
        let two_avail = TwoAvail {
            count: 2,
            index: 0,
            items: [n1, n2],
        };
        let mut avail_out = Vec::new();
        // SAFETY: `&raw const two_avail` preserves full provenance across both `WLAN_AVAILABLE_NETWORK` entries.
        unsafe {
            parse_available_network_list(
                (&raw const two_avail).cast::<WLAN_AVAILABLE_NETWORK_LIST>(),
                &iface,
                now,
                &mut avail_out,
            );
        }
        assert_eq!(avail_out.len(), 2);
        assert_eq!(avail_out[0].profile_name, "X");
        assert!(avail_out[0].connected);
        assert_eq!(avail_out[1].profile_name, "Y");
        assert!(!avail_out[1].connected);

        #[repr(C)]
        struct TwoProfiles {
            count: u32,
            index: u32,
            items: [WLAN_PROFILE_INFO; 2],
        }
        assert_eq!(
            std::mem::offset_of!(TwoProfiles, items),
            std::mem::offset_of!(WLAN_PROFILE_INFO_LIST, ProfileInfo)
        );
        let mut p1 = WLAN_PROFILE_INFO {
            dwFlags: 1,
            ..Default::default()
        };
        p1.strProfileName[0] = b'P' as u16;
        let mut p2 = WLAN_PROFILE_INFO {
            dwFlags: 2,
            ..Default::default()
        };
        p2.strProfileName[0] = b'Q' as u16;
        let two_profiles = TwoProfiles {
            count: 2,
            index: 0,
            items: [p1, p2],
        };
        // SAFETY: `&raw const two_profiles` preserves full provenance across both `WLAN_PROFILE_INFO` entries.
        let parsed_profiles =
            unsafe { parse_profile_list_entries((&raw const two_profiles).cast::<WLAN_PROFILE_INFO_LIST>()) };
        assert_eq!(parsed_profiles, vec![("P".to_string(), 1), ("Q".to_string(), 2)]);
    }

    #[test]
    fn test_parse_bss_list_bounds_and_ie_overflow_guards() {
        #[repr(C)]
        struct TwoBssList {
            total_size: u32,
            count: u32,
            entries: [WLAN_BSS_ENTRY; 2],
            ie_bytes: [u8; 6],
        }
        assert_eq!(
            std::mem::offset_of!(TwoBssList, entries),
            std::mem::offset_of!(WLAN_BSS_LIST, wlanBssEntries)
        );
        let iface = WlanInterfaceInfo {
            guid: "{00000000-0000-0000-0000-000000000001}".to_string(),
            description: "TestWiFi".to_string(),
            state: "connected".to_string(),
            mac_address: None,
        };

        let mut e0 = WLAN_BSS_ENTRY {
            dot11Bssid: [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
            ulIeOffset: u32::try_from(
                std::mem::offset_of!(TwoBssList, ie_bytes) - std::mem::offset_of!(TwoBssList, entries),
            )
            .unwrap_or(u32::MAX),
            ulIeSize: 6,
            ..Default::default()
        };
        e0.dot11Ssid.uSSIDLength = 3;
        e0.dot11Ssid.ucSSID[..3].copy_from_slice(b"AP0");

        let mut e1 = WLAN_BSS_ENTRY {
            dot11Bssid: [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
            ulIeOffset: u32::MAX,
            ulIeSize: 8,
            ..Default::default()
        };
        e1.dot11Ssid.uSSIDLength = 3;
        e1.dot11Ssid.ucSSID[..3].copy_from_slice(b"AP1");

        let full_buf = TwoBssList {
            total_size: u32::try_from(size_of::<TwoBssList>()).unwrap_or(u32::MAX),
            count: 2,
            entries: [e0, e1],
            ie_bytes: [0x00, 0x04, b'T', b'e', b's', b't'],
        };

        let mut records = Vec::new();
        // SAFETY: `&raw const full_buf` has size `dwTotalSize` and covers both entries plus `ie_bytes`.
        unsafe { parse_bss_list((&raw const full_buf).cast::<WLAN_BSS_LIST>(), &iface, &mut records) };
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].ssid, "AP0");
        assert_eq!(records[0].raw_ies, vec![0x00, 0x04, b'T', b'e', b's', b't']);
        assert_eq!(records[1].ssid, "AP1");
        assert!(records[1].raw_ies.is_empty());

        let mut truncated = full_buf;
        truncated.total_size =
            u32::try_from(std::mem::offset_of!(WLAN_BSS_LIST, wlanBssEntries) - 1).unwrap_or(u32::MAX);
        let mut trunc_out = Vec::new();
        // SAFETY: `parse_bss_list` reads only header fields before short-circuiting on `total_size < entries_off`.
        unsafe { parse_bss_list((&raw const truncated).cast::<WLAN_BSS_LIST>(), &iface, &mut trunc_out) };
        assert!(trunc_out.is_empty());

        truncated.total_size =
            u32::try_from(std::mem::offset_of!(WLAN_BSS_LIST, wlanBssEntries) + size_of::<WLAN_BSS_ENTRY>())
                .unwrap_or(u32::MAX);
        let mut one_out = Vec::new();
        // SAFETY: `total_size` allows only the first `WLAN_BSS_ENTRY` and rejects the second entry before `add(1)`.
        unsafe { parse_bss_list((&raw const truncated).cast::<WLAN_BSS_LIST>(), &iface, &mut one_out) };
        assert_eq!(one_out.len(), 1);
        assert_eq!(one_out[0].ssid, "AP0");
        assert!(one_out[0].raw_ies.is_empty());
    }

    #[test]
    fn test_parse_hosted_network_status_zero_and_multi_peers() {
        #[repr(C)]
        struct TwoPeersStatus {
            hosted_state: windows::Win32::NetworkManagement::WiFi::WLAN_HOSTED_NETWORK_STATE,
            ip_device_id: GUID,
            bssid: [u8; 6],
            phy_type: DOT11_PHY_TYPE,
            channel_freq: u32,
            num_peers: u32,
            peers: [WLAN_HOSTED_NETWORK_PEER_STATE; 2],
        }
        assert_eq!(
            std::mem::offset_of!(TwoPeersStatus, peers),
            std::mem::offset_of!(WLAN_HOSTED_NETWORK_STATUS, PeerList)
        );

        let empty = WLAN_HOSTED_NETWORK_STATUS::default();
        // SAFETY: `&raw const empty` points to an initialized `WLAN_HOSTED_NETWORK_STATUS` with `dwNumberOfPeers == 0`.
        let parsed_empty = unsafe { parse_hosted_network_status(&raw const empty, None, 0) };
        assert_eq!(parsed_empty.active_peers, 0);
        assert!(parsed_empty.peers.is_empty());

        let status = TwoPeersStatus {
            hosted_state: wlan_hosted_network_active,
            ip_device_id: GUID::from_u128(0x1234),
            bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            phy_type: dot11_phy_type_ht,
            channel_freq: 2_437_000,
            num_peers: 2,
            peers: [
                WLAN_HOSTED_NETWORK_PEER_STATE {
                    PeerMacAddress: [0x02, 0x01, 0x02, 0x03, 0x04, 0x05],
                    PeerAuthState: wlan_hosted_network_peer_state_authenticated,
                },
                WLAN_HOSTED_NETWORK_PEER_STATE {
                    PeerMacAddress: [0x02, 0x06, 0x07, 0x08, 0x09, 0x0a],
                    PeerAuthState: Default::default(),
                },
            ],
        };
        // SAFETY: `&raw const status` preserves full provenance over both `WLAN_HOSTED_NETWORK_PEER_STATE` peers.
        let parsed = unsafe {
            parse_hosted_network_status(
                (&raw const status).cast::<WLAN_HOSTED_NETWORK_STATUS>(),
                Some("SoftAP".to_string()),
                10,
            )
        };
        assert_eq!(parsed.state, "Active");
        assert_eq!(parsed.active_peers, 2);
        assert_eq!(parsed.peers.len(), 2);
        assert_eq!(parsed.peers[0].auth_state, "Authenticated");
        assert_eq!(parsed.peers[1].auth_state, "Invalid");
    }
}
