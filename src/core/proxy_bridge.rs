use crate::core::structure::{
    AppProxyAction, AppProxyEndpoint, AppProxyFlow, AppProxyProtocol, AppProxyRuleSpec, AppProxyStatus,
    AppProxySyncRequest, DEFAULT_APP_PROXY_RELAY_TCP_PORT, DEFAULT_APP_PROXY_RELAY_UDP_PORT,
};
use anyhow::Result;

#[cfg(windows)]
mod platform {
    use super::*;
    use anyhow::{Context as _, anyhow, bail};
    use once_cell::sync::Lazy;
    use parking_lot::Mutex;
    use std::collections::HashMap;
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::os::windows::ffi::OsStrExt as _;
    use std::path::PathBuf;
    use tracing::{info, warn};
    use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    type WinBool = c_int;

    const MAX_PROXY_CONFIGS: usize = 32;
    const PB_FLOWS_MAX: usize = 400;

    /// Built-in safety exclusions so Mihomo / Clash Verge itself can never loop back into ProxyBridge.
    const SAFETY_DIRECT_PROCESSES: [&str; 4] = [
        "verge-mihomo.exe",
        "verge-mihomo-alpha.exe",
        "clash-verge.exe",
        "clash-verge-service.exe",
    ];

    const PROXY_TYPE_HTTP: c_int = 0;
    const PROXY_TYPE_SOCKS5: c_int = 1;

    const RULE_ACTION_PROXY: c_int = 0;
    const RULE_ACTION_DIRECT: c_int = 1;
    const RULE_ACTION_BLOCK: c_int = 2;

    const RULE_PROTOCOL_TCP: c_int = 0;
    const RULE_PROTOCOL_UDP: c_int = 1;
    const RULE_PROTOCOL_BOTH: c_int = 2;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct PbFlow {
        id: u64,
        pid: u32,
        proxy_config_id: u32,
        rule_id: u32,
        age_ms: u32,
        sent: u64,
        received: u64,
        port: u16,
        is_udp: u8,
        is_ipv6: u8,
        dest: [u8; 16],
        name: [c_char; 40],
        host: [c_char; 64],
    }

    impl Default for PbFlow {
        fn default() -> Self {
            Self {
                id: 0,
                pid: 0,
                proxy_config_id: 0,
                rule_id: 0,
                age_ms: 0,
                sent: 0,
                received: 0,
                port: 0,
                is_udp: 0,
                is_ipv6: 0,
                dest: [0; 16],
                name: [0; 40],
                host: [0; 64],
            }
        }
    }

    type FnAddProxyConfig = unsafe extern "C" fn(
        proxy_type: c_int,
        proxy_ip: *const c_char,
        proxy_port: u16,
        username: *const c_char,
        password: *const c_char,
        send_domain_to_proxy: WinBool,
    ) -> u32;
    type FnEditProxyConfig = unsafe extern "C" fn(
        config_id: u32,
        proxy_type: c_int,
        proxy_ip: *const c_char,
        proxy_port: u16,
        username: *const c_char,
        password: *const c_char,
        send_domain_to_proxy: WinBool,
    ) -> WinBool;
    type FnDeleteProxyConfig = unsafe extern "C" fn(config_id: u32) -> WinBool;
    type FnAddRule = unsafe extern "C" fn(
        process_name: *const c_char,
        target_hosts: *const c_char,
        target_ports: *const c_char,
        target_domains: *const c_char,
        protocol: c_int,
        action: c_int,
        proxy_config_id: u32,
        localhost_via_proxy: WinBool,
    ) -> u32;
    type FnDeleteRule = unsafe extern "C" fn(rule_id: u32) -> WinBool;
    type FnSetEnabled = unsafe extern "C" fn(enable: WinBool);
    type FnSetTrafficLoggingEnabled = unsafe extern "C" fn(enable: WinBool);
    type FnLogCallback = unsafe extern "C" fn(message: *const c_char);
    type FnSetLogCallback = unsafe extern "C" fn(callback: Option<FnLogCallback>);
    type FnGetFlows = unsafe extern "C" fn(out: *mut PbFlow, max: u32) -> u32;
    type FnSetRelayPorts = unsafe extern "C" fn(tcp_port: u16, udp_port: u16) -> WinBool;
    type FnStart = unsafe extern "C" fn() -> WinBool;
    type FnStop = unsafe extern "C" fn() -> WinBool;

    static LAST_DLL_ERROR: Lazy<Mutex<Option<String>>> = Lazy::new(|| Mutex::new(None));

    unsafe extern "C" fn on_proxy_bridge_log(message: *const c_char) {
        if message.is_null() {
            return;
        }
        let text = unsafe { CStr::from_ptr(message) }.to_string_lossy().into_owned();
        if text.contains("Failed") || text.contains("failed") || text.contains("Error") || text.contains("error") {
            warn!("ProxyBridgeCore: {text}");
            *LAST_DLL_ERROR.lock() = Some(text);
        } else {
            info!("ProxyBridgeCore: {text}");
        }
    }

    struct ProxyBridgeDll {
        module: HMODULE,
        add_proxy_config: FnAddProxyConfig,
        edit_proxy_config: Option<FnEditProxyConfig>,
        delete_proxy_config: FnDeleteProxyConfig,
        add_rule: FnAddRule,
        delete_rule: FnDeleteRule,
        set_enabled: FnSetEnabled,
        set_traffic_logging_enabled: FnSetTrafficLoggingEnabled,
        set_log_callback: Option<FnSetLogCallback>,
        get_flows: Option<FnGetFlows>,
        set_relay_ports: Option<FnSetRelayPorts>,
        start: FnStart,
        stop: FnStop,
    }

    // SAFETY: ProxyBridgeCore.dll exports are synchronized internally with SRWLOCK and accessed
    // exclusively under ENGINE_STATE's Mutex.
    unsafe impl Send for ProxyBridgeDll {}

    impl Drop for ProxyBridgeDll {
        fn drop(&mut self) {
            if !self.module.is_null() {
                unsafe {
                    if let Some(cb_setter) = self.set_log_callback {
                        cb_setter(None);
                    }
                    (self.stop)();
                    FreeLibrary(self.module);
                }
            }
        }
    }

    fn dll_path() -> Result<PathBuf> {
        let exe = std::env::current_exe().context("failed to determine service executable path")?;
        let dir = exe.parent().context("service executable has no parent directory")?;
        Ok(dir.join("ProxyBridgeCore.dll"))
    }

    unsafe fn load_symbol<T: Copy>(module: HMODULE, name: &'static [u8]) -> Result<T> {
        let ptr = unsafe { GetProcAddress(module, name.as_ptr()) };
        let Some(func) = ptr else {
            let symbol = CStr::from_bytes_with_nul(name)
                .map(|c| c.to_string_lossy().into_owned())
                .unwrap_or_else(|_| "<invalid>".to_owned());
            bail!("ProxyBridgeCore.dll is missing required export {symbol}");
        };
        Ok(unsafe { std::mem::transmute_copy::<*const c_void, T>(&(func as *const c_void)) })
    }

    impl ProxyBridgeDll {
        fn load() -> Result<Self> {
            let path = dll_path()?;
            if !path.is_file() {
                bail!(
                    "ProxyBridgeCore.dll was not found beside the service binary ({})",
                    path.display()
                );
            }
            let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
            wide.push(0);
            let module = unsafe {
                LoadLibraryExW(
                    wide.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
                )
            };
            if module.is_null() {
                let err = std::io::Error::last_os_error();
                bail!("failed to load {}: {err}", path.display());
            }

            let load_result = (|| -> Result<Self> {
                unsafe {
                    let add_proxy_config = load_symbol(module, b"ProxyBridge_AddProxyConfig\0")?;
                    let edit_proxy_config =
                        load_symbol::<FnEditProxyConfig>(module, b"ProxyBridge_EditProxyConfig\0").ok();
                    let delete_proxy_config = load_symbol(module, b"ProxyBridge_DeleteProxyConfig\0")?;
                    let add_rule = load_symbol(module, b"ProxyBridge_AddRule\0")?;
                    let delete_rule = load_symbol(module, b"ProxyBridge_DeleteRule\0")?;
                    let set_enabled = load_symbol(module, b"ProxyBridge_SetEnabled\0")?;
                    let set_traffic_logging_enabled = load_symbol(module, b"ProxyBridge_SetTrafficLoggingEnabled\0")?;
                    let set_log_callback =
                        load_symbol::<FnSetLogCallback>(module, b"ProxyBridge_SetLogCallback\0").ok();
                    let get_flows = load_symbol(module, b"ProxyBridge_GetFlows\0").ok();
                    let set_relay_ports = load_symbol(module, b"ProxyBridge_SetRelayPorts\0").ok();
                    let start = load_symbol(module, b"ProxyBridge_Start\0")?;
                    let stop = load_symbol(module, b"ProxyBridge_Stop\0")?;
                    if let Some(cb_setter) = set_log_callback {
                        cb_setter(Some(on_proxy_bridge_log));
                    }
                    Ok(Self {
                        module,
                        add_proxy_config,
                        edit_proxy_config,
                        delete_proxy_config,
                        add_rule,
                        delete_rule,
                        set_enabled,
                        set_traffic_logging_enabled,
                        set_log_callback,
                        get_flows,
                        set_relay_ports,
                        start,
                        stop,
                    })
                }
            })();

            if load_result.is_err() {
                unsafe { FreeLibrary(module) };
            }
            load_result
        }
    }

    struct EngineState {
        dll: Option<ProxyBridgeDll>,
        driver_running: bool,
        enabled: bool,
        udp_relay_started: bool,
        endpoint_ids: HashMap<String, u32>,
        endpoint_configs: HashMap<String, (u32, AppProxyEndpoint)>,
        proxy_config_ids: Vec<u32>,
        rule_ids: Vec<u32>,
        applied_endpoints: Vec<AppProxyEndpoint>,
        applied_rules: Vec<AppProxyRuleSpec>,
        applied_relay_tcp_port: u16,
        applied_relay_udp_port: u16,
        last_error: Option<String>,
    }

    impl Default for EngineState {
        fn default() -> Self {
            Self {
                dll: None,
                driver_running: false,
                enabled: false,
                udp_relay_started: false,
                endpoint_ids: HashMap::new(),
                endpoint_configs: HashMap::new(),
                proxy_config_ids: Vec::new(),
                rule_ids: Vec::new(),
                applied_endpoints: Vec::new(),
                applied_rules: Vec::new(),
                applied_relay_tcp_port: DEFAULT_APP_PROXY_RELAY_TCP_PORT,
                applied_relay_udp_port: DEFAULT_APP_PROXY_RELAY_UDP_PORT,
                last_error: None,
            }
        }
    }

    static ENGINE: Lazy<Mutex<EngineState>> = Lazy::new(|| Mutex::new(EngineState::default()));

    fn to_cstring(value: &str, field: &str) -> Result<CString> {
        CString::new(value).map_err(|_| anyhow!("{field} contains an interior NUL byte"))
    }

    fn optional_cstring(value: Option<&str>, field: &str) -> Result<Option<CString>> {
        match value.map(str::trim).filter(|s| !s.is_empty()) {
            Some(text) => Ok(Some(to_cstring(text, field)?)),
            None => Ok(None),
        }
    }

    fn c_char_buf_to_string(buf: &[c_char]) -> String {
        let bytes: Vec<u8> = buf.iter().take_while(|&&ch| ch != 0).map(|&ch| ch as u8).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    impl EngineState {
        fn ensure_dll(&mut self) -> Result<()> {
            if self.dll.is_none() {
                match ProxyBridgeDll::load() {
                    Ok(dll) => {
                        self.dll = Some(dll);
                    }
                    Err(error) => {
                        self.last_error = Some(error.to_string());
                        return Err(error);
                    }
                }
            }
            Ok(())
        }

        fn clear_rules(&mut self) {
            if let Some(dll) = &self.dll {
                for rule_id in self.rule_ids.drain(..) {
                    unsafe {
                        (dll.delete_rule)(rule_id);
                    }
                }
            } else {
                self.rule_ids.clear();
            }
        }

        fn clear_endpoints(&mut self) {
            if let Some(dll) = &self.dll {
                for config_id in self.proxy_config_ids.drain(..) {
                    unsafe {
                        (dll.delete_proxy_config)(config_id);
                    }
                }
            } else {
                self.proxy_config_ids.clear();
            }
            self.endpoint_ids.clear();
            self.endpoint_configs.clear();
        }

        fn stop_engine(&mut self) {
            if self.driver_running {
                if let Some(dll) = &self.dll {
                    unsafe {
                        (dll.set_enabled)(0);
                        (dll.stop)();
                    }
                }
                self.driver_running = false;
                self.udp_relay_started = false;
                info!("ProxyBridge engine stopped");
            }
            self.clear_rules();
            self.clear_endpoints();
            self.applied_endpoints.clear();
            self.applied_rules.clear();
            self.enabled = false;
        }

        fn pause_engine(&mut self) {
            if self.driver_running {
                if let Some(dll) = &self.dll {
                    unsafe {
                        (dll.set_enabled)(0);
                    }
                }
                self.clear_rules();
                self.applied_rules.clear();
                self.enabled = false;
                info!("ProxyBridge paused (WinDivert kept warm for instant hot-resume)");
            } else {
                self.clear_rules();
                self.applied_rules.clear();
                self.enabled = false;
            }
        }

        fn parse_proxy_type(endpoint: &AppProxyEndpoint) -> Result<c_int> {
            match endpoint.proxy_type.to_ascii_lowercase().as_str() {
                "http" => Ok(PROXY_TYPE_HTTP),
                "socks5" | "socks" => Ok(PROXY_TYPE_SOCKS5),
                other => bail!("unsupported proxy_type '{other}' for endpoint '{}'", endpoint.id),
            }
        }

        fn upsert_endpoint(&mut self, endpoint: &AppProxyEndpoint) -> Result<()> {
            if endpoint.port == 0 || endpoint.host.trim().is_empty() {
                bail!("invalid proxy endpoint '{}': empty host or port 0", endpoint.id);
            }
            let proxy_type = Self::parse_proxy_type(endpoint)?;
            let host_c = to_cstring(endpoint.host.trim(), "endpoint host")?;
            let user_c = optional_cstring(endpoint.username.as_deref(), "endpoint username")?;
            let pass_c = optional_cstring(endpoint.password.as_deref(), "endpoint password")?;
            let send_domain = if endpoint.send_domain_to_proxy { 1 } else { 0 };

            if let Some((existing_id, prev_ep)) = self.endpoint_configs.get(&endpoint.id).cloned() {
                if prev_ep == *endpoint {
                    return Ok(());
                }
                let dll = self.dll.as_ref().context("ProxyBridge DLL is not loaded")?;
                let edit_fn = dll
                    .edit_proxy_config
                    .context("ProxyBridge_EditProxyConfig is not exported by installed DLL")?;
                let ok = unsafe {
                    edit_fn(
                        existing_id,
                        proxy_type,
                        host_c.as_ptr(),
                        endpoint.port,
                        user_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                        pass_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                        send_domain,
                    ) != 0
                };
                if !ok {
                    bail!(
                        "ProxyBridge_EditProxyConfig failed for '{}' ({}:{})",
                        endpoint.id,
                        endpoint.host,
                        endpoint.port
                    );
                }
                self.endpoint_configs
                    .insert(endpoint.id.clone(), (existing_id, endpoint.clone()));
                return Ok(());
            }

            let dll = self.dll.as_ref().context("ProxyBridge DLL is not loaded")?;
            let config_id = unsafe {
                (dll.add_proxy_config)(
                    proxy_type,
                    host_c.as_ptr(),
                    endpoint.port,
                    user_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                    pass_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                    send_domain,
                )
            };
            if config_id == 0 {
                bail!(
                    "ProxyBridge_AddProxyConfig failed for '{}' ({}:{})",
                    endpoint.id,
                    endpoint.host,
                    endpoint.port
                );
            }
            self.proxy_config_ids.push(config_id);
            self.endpoint_ids.insert(endpoint.id.clone(), config_id);
            self.endpoint_configs
                .insert(endpoint.id.clone(), (config_id, endpoint.clone()));
            Ok(())
        }

        fn install_rules(&mut self, rules: &[AppProxyRuleSpec]) -> Result<usize> {
            let dll = self.dll.as_ref().context("ProxyBridge DLL is not loaded")?;
            let mut installed_user_rules = 0usize;

            // Always bypass Clash Verge & Mihomo itself first to guarantee loop freedom.
            for process in SAFETY_DIRECT_PROCESSES {
                let proc_c = to_cstring(process, "safety process")?;
                let id = unsafe {
                    (dll.add_rule)(
                        proc_c.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        RULE_PROTOCOL_BOTH,
                        RULE_ACTION_DIRECT,
                        0,
                        0,
                    )
                };
                if id != 0 {
                    self.rule_ids.push(id);
                }
            }

            for rule in rules {
                if !rule.enabled {
                    continue;
                }
                let proc_trimmed = rule.process_name.trim();
                if proc_trimmed.is_empty() {
                    continue;
                }
                let proc_c = to_cstring(proc_trimmed, "process_name")?;
                let hosts_c = optional_cstring(rule.target_hosts.as_deref(), "target_hosts")?;
                let ports_c = optional_cstring(rule.target_ports.as_deref(), "target_ports")?;
                let domains_c = optional_cstring(rule.target_domains.as_deref(), "target_domains")?;

                let protocol = match rule.protocol {
                    AppProxyProtocol::Tcp => RULE_PROTOCOL_TCP,
                    AppProxyProtocol::Udp => RULE_PROTOCOL_UDP,
                    AppProxyProtocol::Both => RULE_PROTOCOL_BOTH,
                };
                let action = match rule.action {
                    AppProxyAction::Proxy => RULE_ACTION_PROXY,
                    AppProxyAction::Direct => RULE_ACTION_DIRECT,
                    AppProxyAction::Block => RULE_ACTION_BLOCK,
                };
                let config_id = if rule.action == AppProxyAction::Proxy {
                    match rule.endpoint_id.as_deref() {
                        Some(endpoint_id) => *self
                            .endpoint_ids
                            .get(endpoint_id)
                            .or_else(|| self.endpoint_ids.get("default"))
                            .unwrap_or(&0),
                        None => *self.endpoint_ids.get("default").unwrap_or(&0),
                    }
                } else {
                    0
                };

                let rule_id = unsafe {
                    (dll.add_rule)(
                        proc_c.as_ptr(),
                        hosts_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                        ports_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                        domains_c.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
                        protocol,
                        action,
                        config_id,
                        if rule.localhost_via_proxy { 1 } else { 0 },
                    )
                };
                if rule_id == 0 {
                    bail!("ProxyBridge_AddRule failed for process '{}'", proc_trimmed);
                }
                self.rule_ids.push(rule_id);
                installed_user_rules += 1;
            }
            Ok(installed_user_rules)
        }

        fn check_relay_ports_free(tcp_port: u16, udp_port: u16) -> Result<()> {
            if tcp_port < 1024 || udp_port < 1024 || tcp_port == udp_port {
                bail!("Invalid ProxyBridge relay ports TCP:{tcp_port} / UDP:{udp_port} (must be >= 1024 and distinct)");
            }
            if let Err(err) = std::net::TcpListener::bind(("0.0.0.0", tcp_port)) {
                bail!(
                    "ProxyBridge TCP relay port {tcp_port} is already in use ({err}). Change the relay port in App Proxy settings or stop the conflicting program (e.g. standalone ProxyBridgeSvc)."
                );
            }
            if let Err(err) = std::net::UdpSocket::bind(("0.0.0.0", udp_port)) {
                bail!(
                    "ProxyBridge UDP relay port {udp_port} is already in use ({err}). Change the relay port in App Proxy settings or stop the conflicting program."
                );
            }
            Ok(())
        }

        fn sync(&mut self, request: AppProxySyncRequest) -> Result<AppProxyStatus> {
            let active_user_rules: Vec<AppProxyRuleSpec> = request
                .rules
                .iter()
                .filter(|r| r.enabled && !r.process_name.trim().is_empty())
                .cloned()
                .collect();

            let relay_tcp_port = if request.relay_tcp_port >= 1024 {
                request.relay_tcp_port
            } else {
                DEFAULT_APP_PROXY_RELAY_TCP_PORT
            };
            let relay_udp_port = if request.relay_udp_port >= 1024 {
                request.relay_udp_port
            } else {
                DEFAULT_APP_PROXY_RELAY_UDP_PORT
            };

            if !request.enabled || active_user_rules.is_empty() {
                // Pause in-place (like upstream ProxyBridge_SetEnabled(FALSE)) so toggling Off -> On
                // never tears down and reloads the WinDivert kernel driver.
                self.pause_engine();
                if !self.driver_running {
                    self.applied_relay_tcp_port = relay_tcp_port;
                    self.applied_relay_udp_port = relay_udp_port;
                }
                self.last_error = None;
                return Ok(self.status_snapshot());
            }

            if request.endpoints.len() > MAX_PROXY_CONFIGS {
                bail!(
                    "ProxyBridge supports at most {MAX_PROXY_CONFIGS} proxy endpoints (got {})",
                    request.endpoints.len()
                );
            }

            self.ensure_dll()?;

            let ports_unchanged =
                self.applied_relay_tcp_port == relay_tcp_port && self.applied_relay_udp_port == relay_udp_port;
            let has_socks5 = request
                .endpoints
                .iter()
                .any(|ep| matches!(ep.proxy_type.to_ascii_lowercase().as_str(), "socks5" | "socks"));
            let needs_udp_restart = has_socks5 && !self.udp_relay_started;

            // Fast path: already active with identical configuration.
            if self.driver_running
                && self.enabled
                && ports_unchanged
                && self.applied_endpoints == request.endpoints
                && self.applied_rules == active_user_rules
            {
                self.last_error = None;
                return Ok(self.status_snapshot());
            }

            // Live hot-update path: keep WinDivert running while updating endpoints, rules, and enabled state.
            let new_endpoint_count = request
                .endpoints
                .iter()
                .filter(|ep| !self.endpoint_configs.contains_key(&ep.id))
                .count();
            let existing_endpoint_changed = request
                .endpoints
                .iter()
                .any(|ep| self.endpoint_configs.get(&ep.id).is_some_and(|(_, prev)| prev != ep));
            let edit_supported = self.dll.as_ref().is_some_and(|dll| dll.edit_proxy_config.is_some());
            let can_hot_update = self.driver_running
                && ports_unchanged
                && !needs_udp_restart
                && self.proxy_config_ids.len() + new_endpoint_count <= MAX_PROXY_CONFIGS
                && (!existing_endpoint_changed || edit_supported);

            if can_hot_update {
                if let Some(dll) = &self.dll {
                    unsafe { (dll.set_enabled)(0) };
                }

                for endpoint in &request.endpoints {
                    if let Err(error) = self.upsert_endpoint(endpoint) {
                        self.last_error = Some(error.to_string());
                        if self.enabled
                            && let Some(dll) = &self.dll
                        {
                            unsafe { (dll.set_enabled)(1) };
                        }
                        return Err(error);
                    }
                }

                self.clear_rules();
                if let Err(error) = self.install_rules(&active_user_rules) {
                    self.applied_rules.clear();
                    self.enabled = false;
                    self.last_error = Some(error.to_string());
                    return Err(error);
                }

                if let Some(dll) = &self.dll {
                    unsafe {
                        (dll.set_traffic_logging_enabled)(1);
                        (dll.set_enabled)(1);
                    }
                }
                self.applied_endpoints = request.endpoints;
                self.applied_rules = active_user_rules;
                self.enabled = true;
                self.last_error = None;
                info!(
                    "ProxyBridge hot-reloaded without driver restart ({} endpoints, {} rules, relay TCP:{}/UDP:{})",
                    self.applied_endpoints.len(),
                    self.applied_rules.len(),
                    relay_tcp_port,
                    relay_udp_port
                );
                return Ok(self.status_snapshot());
            }

            // Cold start or full reconfigure (relay ports changed, UDP relay newly required, or endpoint slots full).
            self.stop_engine();

            if let Err(error) = Self::check_relay_ports_free(relay_tcp_port, relay_udp_port) {
                self.last_error = Some(error.to_string());
                warn!("{error}");
                return Err(error);
            }

            {
                let dll = self.dll.as_ref().context("ProxyBridge DLL is not loaded")?;
                match dll.set_relay_ports {
                    Some(set_ports) => {
                        if unsafe { set_ports(relay_tcp_port, relay_udp_port) } == 0 {
                            let err = anyhow!(
                                "ProxyBridge_SetRelayPorts failed for TCP:{relay_tcp_port} / UDP:{relay_udp_port}"
                            );
                            self.last_error = Some(err.to_string());
                            return Err(err);
                        }
                    }
                    None if relay_tcp_port != 34_010 || relay_udp_port != 34_011 => {
                        let err = anyhow!(
                            "Installed ProxyBridgeCore.dll does not support custom relay ports; reinstall/update Clash Verge Service"
                        );
                        self.last_error = Some(err.to_string());
                        return Err(err);
                    }
                    None => {}
                }
            }

            for endpoint in &request.endpoints {
                if let Err(error) = self.upsert_endpoint(endpoint) {
                    self.clear_endpoints();
                    self.last_error = Some(error.to_string());
                    return Err(error);
                }
            }

            if let Err(error) = self.install_rules(&active_user_rules) {
                self.clear_rules();
                self.clear_endpoints();
                self.last_error = Some(error.to_string());
                return Err(error);
            }

            *LAST_DLL_ERROR.lock() = None;
            let started = {
                let dll = self.dll.as_ref().context("ProxyBridge DLL is not loaded")?;
                unsafe {
                    (dll.set_traffic_logging_enabled)(1);
                    (dll.set_enabled)(1);
                    (dll.start)() != 0
                }
            };

            if !started {
                self.clear_rules();
                self.clear_endpoints();
                let detail = LAST_DLL_ERROR.lock().clone();
                let err = match detail {
                    Some(msg) => anyhow!("ProxyBridge_Start failed: {msg}"),
                    None => anyhow!(
                        "ProxyBridge_Start failed (verify WinDivert.dll and WinDivert64.sys are present beside clash-verge-service.exe)"
                    ),
                };
                self.last_error = Some(err.to_string());
                warn!("{err}");
                return Err(err);
            }

            self.driver_running = true;
            self.enabled = true;
            self.udp_relay_started = has_socks5;
            self.applied_endpoints = request.endpoints;
            self.applied_rules = active_user_rules;
            self.applied_relay_tcp_port = relay_tcp_port;
            self.applied_relay_udp_port = relay_udp_port;
            self.last_error = None;
            info!(
                "ProxyBridge engine started ({} endpoints, {} rules, relay TCP:{}/UDP:{})",
                self.applied_endpoints.len(),
                self.applied_rules.len(),
                relay_tcp_port,
                relay_udp_port
            );
            Ok(self.status_snapshot())
        }

        fn status_snapshot(&self) -> AppProxyStatus {
            let available = self.dll.is_some() || dll_path().is_ok_and(|path| path.is_file());
            AppProxyStatus {
                available,
                running: self.driver_running && self.enabled,
                enabled: self.enabled,
                active_endpoints: if self.enabled { self.applied_endpoints.len() } else { 0 },
                active_rules: if self.enabled { self.applied_rules.len() } else { 0 },
                relay_tcp_port: self.applied_relay_tcp_port,
                relay_udp_port: self.applied_relay_udp_port,
                last_error: self.last_error.clone(),
            }
        }

        fn flows(&self) -> Vec<AppProxyFlow> {
            if !self.driver_running || !self.enabled {
                return Vec::new();
            }
            let Some(dll) = &self.dll else {
                return Vec::new();
            };
            let Some(get_flows) = dll.get_flows else {
                return Vec::new();
            };
            let mut raw = vec![PbFlow::default(); PB_FLOWS_MAX];
            let count = unsafe { get_flows(raw.as_mut_ptr(), PB_FLOWS_MAX as u32) } as usize;
            let count = count.min(PB_FLOWS_MAX);
            raw[..count]
                .iter()
                .map(|flow| AppProxyFlow {
                    id: flow.id,
                    pid: flow.pid,
                    proxy_config_id: flow.proxy_config_id,
                    rule_id: flow.rule_id,
                    age_ms: flow.age_ms,
                    sent: flow.sent,
                    received: flow.received,
                    port: flow.port,
                    is_udp: flow.is_udp != 0,
                    is_ipv6: flow.is_ipv6 != 0,
                    process_name: c_char_buf_to_string(&flow.name),
                    host: c_char_buf_to_string(&flow.host),
                })
                .collect()
        }
    }

    pub async fn sync_app_proxy(request: AppProxySyncRequest) -> Result<AppProxyStatus> {
        tokio::task::spawn_blocking(move || ENGINE.lock().sync(request))
            .await
            .map_err(|err| anyhow!("ProxyBridge worker task panicked: {err}"))?
    }

    pub async fn stop_app_proxy() -> Result<AppProxyStatus> {
        tokio::task::spawn_blocking(|| {
            let mut state = ENGINE.lock();
            state.stop_engine();
            state.status_snapshot()
        })
        .await
        .map_err(|err| anyhow!("ProxyBridge worker task panicked: {err}"))
    }

    pub fn app_proxy_status() -> AppProxyStatus {
        ENGINE.lock().status_snapshot()
    }

    pub fn app_proxy_flows() -> Vec<AppProxyFlow> {
        ENGINE.lock().flows()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn pb_flow_layout_matches_c_abi() {
            assert_eq!(std::mem::size_of::<PbFlow>(), 168);
            assert_eq!(std::mem::align_of::<PbFlow>(), 8);
        }
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub async fn sync_app_proxy(_request: AppProxySyncRequest) -> Result<AppProxyStatus> {
        anyhow::bail!("App Proxy (ProxyBridge) is only supported on Windows")
    }

    pub async fn stop_app_proxy() -> Result<AppProxyStatus> {
        Ok(app_proxy_status())
    }

    pub fn app_proxy_status() -> AppProxyStatus {
        AppProxyStatus {
            available: false,
            running: false,
            enabled: false,
            active_endpoints: 0,
            active_rules: 0,
            relay_tcp_port: DEFAULT_APP_PROXY_RELAY_TCP_PORT,
            relay_udp_port: DEFAULT_APP_PROXY_RELAY_UDP_PORT,
            last_error: Some("App Proxy (ProxyBridge) is only supported on Windows".to_owned()),
        }
    }

    pub fn app_proxy_flows() -> Vec<AppProxyFlow> {
        Vec::new()
    }
}

pub use platform::{app_proxy_flows, app_proxy_status, stop_app_proxy, sync_app_proxy};
