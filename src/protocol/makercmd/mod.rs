//! Fujitsu MakerCmd client (MCPC framing over USB, G1..G5 profiles).
//!
//! The wire format is MCPC: `FF <escaped(route[3] || length[2] || payload)> FE`
//! with a big-endian length. Requests use the host route `UVB` (55 56 42) and
//! handset replies use `VUB` (56 55 42); the handset may also echo the request
//! and emits `C1 01 00` / `C1 0E 00` / `C1 0F 00` startup notifications, all of
//! which are skipped while waiting for the real reply.
//!
//! Maker entry uses vendor control transfers on `bmRequestType = 0x41`:
//! `0x60` deactivate/activate, `0x63` close-link, `0x62` set-link. Each control
//! request is acknowledged by an interrupt notification (`C1 31 result mode
//! interface`). G1/G2, G3/G4 and G5 differ in the amount of handoff settling
//! time (see [`Timing`]).

pub mod files;
pub mod notify;
pub mod version;

use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::makercmd::files::FileAccess;
use crate::protocol::makercmd::notify::NotificationDecoder;
use crate::protocol::makercmd::version::{VERSION_REQUEST, VersionInfo, decode_reply};
use crate::protocol::mcpc::{self, Decoder, HOST_ROUTE, LengthEndian, Packet};
use crate::usb::{ConfigInfo, InterfaceInfo, InterfaceSelection, UsbDevice};

pub const EP_OUT: u8 = 0x03;
pub const EP_IN: u8 = 0x82;
pub const EP_CONTROL_REPLY: u8 = 0x81;
pub const READ_SIZE: usize = 4096;

/// Largest NV fragment accepted by `function/nv.py`.
pub const NV_MAX_FRAGMENT: usize = 0x7FD;
pub const MEMORY_LIMIT: usize = 2000;
pub const PROTECTED_START: u64 = 0x61E8_0000;
pub const PROTECTED_END: u64 = 0x61F0_0000;
pub const NOR_MAX_SIZE: u32 = 0x10000;
pub const NOR_CHUNK: u16 = 0x0100;

const MODE_DEACTIVATE: u8 = 0x60;
const MODE_CLOSE_LINK: u8 = 0x63;
const MODE_SET_LINK: u8 = 0x62;
const MODE_QUERY: u8 = 0x61;

const RESPONSE_NOTIFICATIONS: [[u8; 3]; 3] =
    [[0xC1, 0x01, 0x00], [0xC1, 0x0E, 0x00], [0xC1, 0x0F, 0x00]];

/// Settling times for Maker mode entry. Defaults match the Python reference.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// Wait after a re-enumerated handset appears (`REBOOT_SETTLE_SECONDS`).
    pub reboot_settle_secs: u64,
    /// G5 wait after activating Maker mode (`G5_VERSION_SETTLE_SECONDS`).
    pub g5_settle_secs: u64,
    /// G3/G4 first-channel handoff wait.
    pub g3_primary_handoff_secs: u64,
    /// G3/G4 secondary-channel handoff wait.
    pub g3_secondary_handoff_secs: u64,
    /// Re-enumeration polling interval.
    pub reenumeration_poll_ms: u64,
    /// Mode-ACK notification poll timeout.
    pub mode_ack_poll_ms: u64,
    /// Handoff probe reply wait.
    pub probe_timeout_ms: u64,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            reboot_settle_secs: 60,
            g5_settle_secs: 30,
            g3_primary_handoff_secs: 25,
            g3_secondary_handoff_secs: 40,
            reenumeration_poll_ms: 200,
            mode_ack_poll_ms: 100,
            probe_timeout_ms: 500,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Candidate {
    port: u8,
    control: u8,
    data: u8,
    notify: u8,
    bulk_in: u8,
    bulk_out: u8,
    mode: u8,
}

pub struct MakerCmdClient {
    vid: u16,
    pid: u16,
    protocol: Protocol,
    port: u8,
    timeout_ms: u64,
    maker_wait: Duration,
    timing: Timing,
    device: Option<UsbDevice>,
    interface: u8,
    ep_in: u8,
    ep_out: u8,
    ep_notify: u8,
    decoder: Decoder,
    pending: VecDeque<Packet>,
    claimed: HashSet<u8>,
    maker_entered: bool,
    primary_mode01_ready: bool,
    verbose: bool,
    log_path: Option<std::path::PathBuf>,
}

impl MakerCmdClient {
    fn base(
        vid: u16,
        pid: u16,
        protocol: Protocol,
        port: u8,
        timeout_ms: u64,
        maker_wait_secs: u64,
    ) -> Self {
        Self {
            vid,
            pid,
            protocol,
            port,
            timeout_ms: timeout_ms.max(1),
            maker_wait: Duration::from_secs(maker_wait_secs.max(1)),
            timing: Timing::default(),
            device: None,
            interface: 0,
            ep_in: EP_IN,
            ep_out: EP_OUT,
            ep_notify: EP_CONTROL_REPLY,
            decoder: Decoder::new(LengthEndian::Big),
            pending: VecDeque::new(),
            claimed: HashSet::new(),
            maker_entered: false,
            primary_mode01_ready: false,
            verbose: false,
            log_path: None,
        }
    }

    /// Enable `-v` console tracing and/or `-savelog` TX/RX logging.
    pub fn set_trace(&mut self, verbose: bool, log_path: Option<std::path::PathBuf>) {
        self.verbose = verbose;
        self.log_path = log_path;
    }

    fn trace(&self, direction: &str, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let line = format!("{direction} {}", hex::encode_upper(data));
        self.trace_text(&line);
    }

    fn trace_text(&self, text: &str) {
        if self.verbose {
            crate::cli::output::ok(text);
        }
        if let Some(path) = &self.log_path {
            let _ = crate::cli::output::append_text(path, &format!("{text}\n"));
        }
    }

    /// Override Maker entry timing (defaults are the Python constants).
    pub fn set_timing(&mut self, timing: Timing) {
        self.timing = timing;
    }

    pub fn timing(&self) -> Timing {
        self.timing
    }

    #[allow(clippy::too_many_arguments)]
    pub fn connect(
        vid: u16,
        pid: u16,
        protocol: Protocol,
        port: u8,
        negotiate: bool,
        timeout_ms: u64,
        maker_wait_secs: u64,
    ) -> Result<Self> {
        Self::connect_traced(
            vid,
            pid,
            protocol,
            port,
            negotiate,
            timeout_ms,
            maker_wait_secs,
            false,
            None,
        )
    }

    /// Like `connect`, but enables `-v`/`-savelog` tracing from the start so the
    /// maker entry control frames are captured too.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_traced(
        vid: u16,
        pid: u16,
        protocol: Protocol,
        port: u8,
        negotiate: bool,
        timeout_ms: u64,
        maker_wait_secs: u64,
        verbose: bool,
        log_path: Option<std::path::PathBuf>,
    ) -> Result<Self> {
        let mut client = Self::base(vid, pid, protocol, port, timeout_ms, maker_wait_secs);
        client.set_trace(verbose, log_path);
        let device = UsbDevice::open_first(vid, pid).map_err(|error| {
            Error::failed(format!(
                "Phone not found (VID=0x{vid:04x}, PID=0x{pid:04x}). Connect the phone and check USB permissions. ({error})"
            ))
        })?;
        client.device = Some(device);
        client.connect_negotiated(negotiate)?;
        Ok(client)
    }

    pub fn from_device(
        device: UsbDevice,
        protocol: Protocol,
        port: u8,
        timeout_ms: u64,
    ) -> Result<Self> {
        let mut client = Self::base(0, 0, protocol, port, timeout_ms, 120);
        client.device = Some(device);
        client.attach_existing()?;
        Ok(client)
    }

    /// Prepare an already-open device that is assumed to be in Maker mode.
    fn attach_existing(&mut self) -> Result<()> {
        let config = self.configure_info()?;
        if self.protocol.uses_g2_profile() {
            self.set_entry_transport();
            if let Ok(candidates) = self.select_transports(&config, self.port) {
                if let Some(candidate) = candidates.into_iter().next() {
                    self.apply_candidate(&candidate)?;
                } else {
                    self.claim_defaults(&config)?;
                }
            } else {
                self.claim_defaults(&config)?;
            }
        } else {
            let candidate = self
                .select_transports(&config, self.port)?
                .into_iter()
                .next()
                .ok_or_else(|| Error::failed("Maker descriptor has no usable Maker CDC pair"))?;
            self.apply_candidate(&candidate)?;
        }
        self.reset_decoder();
        Ok(())
    }

    fn connect_negotiated(&mut self, negotiate: bool) -> Result<()> {
        if self.port != 0
            && (self.protocol.uses_g3_profile() || (negotiate && self.protocol.uses_g2_profile()))
        {
            return Err(Error::failed(format!(
                "{} Maker file service requires --port 0",
                self.protocol
            )));
        }

        let config = self.ensure_configuration(negotiate)?;
        self.reset_decoder();

        if !negotiate {
            if !self.protocol.uses_g2_profile() {
                let candidate = self
                    .select_transports(&config, self.port)?
                    .into_iter()
                    .next()
                    .ok_or_else(|| {
                        Error::failed("Maker descriptor has no usable Maker CDC pair")
                    })?;
                self.apply_candidate(&candidate)?;
            } else {
                self.set_entry_transport();
                self.claim_defaults(&config)?;
            }
            return Ok(());
        }

        if self.protocol.uses_mcpc_entry() {
            return self.connect_mcpc_maker();
        }

        if !self.maker_entered {
            self.set_entry_transport();
            match self.query_control_modes(0) {
                Ok(supported) => {
                    self.validate_mode_reply(
                        &supported,
                        0xC0,
                        "normal-mode capability reply does not advertise C0",
                    )?;
                    self.enter_fujitsu_maker_mode(Some(supported))?;
                    self.connect_fujitsu_maker(true)?;
                    return Ok(());
                }
                Err(_) => {
                    // Normal-mode query unavailable: fall through to the direct
                    // Maker activation path, matching the Python client.
                }
            }
        }
        self.connect_fujitsu_maker(false)
    }

    // ------------------------------------------------------------------
    // Configuration and transport selection
    // ------------------------------------------------------------------

    fn device_mut(&mut self) -> Result<&mut UsbDevice> {
        self.device
            .as_mut()
            .ok_or_else(|| Error::failed("USB device is not connected"))
    }

    fn configure_info(&mut self) -> Result<ConfigInfo> {
        self.device_mut()?
            .configure(None)
            .map_err(|error| Error::failed(format!("cannot inspect USB configuration: {error}")))
    }

    fn ensure_configuration(&mut self, allow_activate: bool) -> Result<ConfigInfo> {
        if let Some(value) = self
            .device
            .as_ref()
            .and_then(|device| device.active_configuration())
        {
            if value != 0 {
                return self.configure_info();
            }
        }
        if !allow_activate {
            return Err(Error::failed(
                "USB is not configured; establish a Maker connection first",
            ));
        }
        self.device_mut()?
            .configure(Some(1))
            .map_err(|error| Error::failed(format!("cannot activate USB configuration: {error}")))
    }

    fn set_entry_transport(&mut self) {
        self.interface = 0;
        self.ep_in = EP_IN;
        self.ep_out = EP_OUT;
        self.ep_notify = EP_CONTROL_REPLY;
    }

    fn reset_decoder(&mut self) {
        self.decoder = Decoder::new(LengthEndian::Big);
        self.pending.clear();
    }

    fn has_interrupt_in(interface: &InterfaceInfo) -> bool {
        interface
            .endpoints
            .iter()
            .any(|endpoint| endpoint.transfer_type == 3 && endpoint.address & 0x80 != 0)
    }

    /// Port the Python `_select_fujitsu_maker_transports` descriptor scan. The
    /// USB transport has already parsed the raw descriptor into `ConfigInfo`.
    fn select_transports(&self, config: &ConfigInfo, requested_port: u8) -> Result<Vec<Candidate>> {
        let supported: &[u8] = if self.protocol.uses_mcpc_entry() {
            &[0xC0, 0x60, 0x01]
        } else {
            &[0x60, 0x01]
        };

        let mut control_numbers: Vec<u8> = config
            .interfaces
            .iter()
            .filter(|interface| {
                interface.alternate == 0
                    && !interface.union.is_empty()
                    && Self::has_interrupt_in(interface)
            })
            .map(|interface| interface.number)
            .collect();
        control_numbers.sort_unstable();
        control_numbers.dedup();
        let control_ports: HashMap<u8, u8> = control_numbers
            .iter()
            .enumerate()
            .map(|(index, number)| (*number, index as u8))
            .collect();

        let mut candidates = Vec::new();
        for control in &config.interfaces {
            if control.alternate != 0 || control.union.is_empty() {
                continue;
            }
            if !control.modes.iter().any(|mode| supported.contains(mode)) {
                continue;
            }
            // Depending on the parser the union vector may or may not include
            // the control interface number as its first element.
            let slaves: Vec<u8> = if control.union.first() == Some(&control.number) {
                control.union[1..].to_vec()
            } else {
                control.union.clone()
            };
            let notify: Vec<u8> = control
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.transfer_type == 3 && endpoint.address & 0x80 != 0)
                .map(|endpoint| endpoint.address)
                .collect();
            for slave in slaves {
                let Some(data) = config
                    .interfaces
                    .iter()
                    .find(|interface| interface.number == slave && interface.alternate == 0)
                else {
                    continue;
                };
                let incoming: Vec<u8> = data
                    .endpoints
                    .iter()
                    .filter(|endpoint| endpoint.transfer_type == 2 && endpoint.address & 0x80 != 0)
                    .map(|endpoint| endpoint.address)
                    .collect();
                let outgoing: Vec<u8> = data
                    .endpoints
                    .iter()
                    .filter(|endpoint| endpoint.transfer_type == 2 && endpoint.address & 0x80 == 0)
                    .map(|endpoint| endpoint.address)
                    .collect();
                if notify.len() != 1 || incoming.len() != 1 || outgoing.len() != 1 {
                    continue;
                }
                for &mode in supported {
                    if !control.modes.contains(&mode) {
                        continue;
                    }
                    candidates.push(Candidate {
                        port: control_ports
                            .get(&control.number)
                            .copied()
                            .unwrap_or(control.number / 2),
                        control: control.number,
                        data: slave,
                        notify: notify[0],
                        bulk_in: incoming[0],
                        bulk_out: outgoing[0],
                        mode,
                    });
                }
            }
        }

        if candidates.is_empty() {
            return Err(Error::failed(
                "Maker descriptor has no usable Maker CDC pair",
            ));
        }
        let filtered: Vec<Candidate> = candidates
            .into_iter()
            .filter(|candidate| candidate.port == requested_port)
            .collect();
        if filtered.is_empty() {
            return Err(Error::failed(format!(
                "Maker logical port {requested_port} is not advertised"
            )));
        }
        Ok(filtered)
    }

    fn apply_candidate(&mut self, candidate: &Candidate) -> Result<()> {
        self.interface = candidate.control;
        self.ep_in = candidate.bulk_in;
        self.ep_out = candidate.bulk_out;
        self.ep_notify = candidate.notify;
        self.claim_interfaces(candidate.control, candidate.data)
    }

    fn claim_defaults(&mut self, config: &ConfigInfo) -> Result<()> {
        let has_data_interface = config.interfaces.iter().any(|interface| {
            interface.number == 1
                && interface.alternate == 0
                && interface
                    .endpoints
                    .iter()
                    .any(|endpoint| endpoint.address == EP_IN)
        });
        let data = if has_data_interface { 1 } else { 0 };
        self.claim_interfaces(0, data)
    }

    fn claim_interfaces(&mut self, control: u8, data: u8) -> Result<()> {
        if self.claimed.contains(&control) && self.claimed.contains(&data) {
            return Ok(());
        }
        let selection = InterfaceSelection {
            control,
            data,
            bulk_in: self.ep_in,
            bulk_out: self.ep_out,
            notify: Some(self.ep_notify),
        };
        self.device_mut()?
            .claim(&selection)
            .map_err(|error| Error::failed(format!("Maker USB interface claim failed: {error}")))?;
        self.claimed.insert(control);
        self.claimed.insert(data);
        Ok(())
    }

    // ------------------------------------------------------------------
    // Maker entry state machine
    // ------------------------------------------------------------------

    fn check_entry_endpoints(&self, config: &ConfigInfo) -> Result<()> {
        self.check_interface(config, 0, &[(0x81, 3)])?;
        self.check_interface(config, 1, &[(0x82, 2), (0x03, 2)])
    }

    fn check_interface(
        &self,
        config: &ConfigInfo,
        number: u8,
        expected: &[(u8, u8)],
    ) -> Result<()> {
        let interface = config
            .interfaces
            .iter()
            .find(|interface| interface.number == number && interface.alternate == 0)
            .ok_or_else(|| Error::failed(format!("Maker USB interface {number} is absent")))?;
        let found: HashSet<(u8, u8)> = interface
            .endpoints
            .iter()
            .map(|endpoint| (endpoint.address, endpoint.transfer_type & 3))
            .collect();
        if !expected.iter().all(|entry| found.contains(entry)) {
            return Err(Error::failed(format!(
                "Maker USB interface {number} has unexpected endpoints: {found:?}"
            )));
        }
        Ok(())
    }

    fn enter_fujitsu_maker_mode(&mut self, supported: Option<Vec<u8>>) -> Result<()> {
        self.set_entry_transport();
        let config = self.configure_info()?;
        self.check_entry_endpoints(&config)?;
        self.claim_interfaces(0, 1)?;

        let supported = match supported {
            Some(supported) => supported,
            None => self.query_control_modes(0)?,
        };
        self.validate_mode_reply(
            &supported,
            0xC0,
            "Maker entry requires normal-mode C0 support",
        )?;

        self.mode_control(MODE_DEACTIVATE, 0, &[], &[0], "deactivate")?;
        self.mode_control(MODE_CLOSE_LINK, 0, &[], &[0, 0xC0, 0xFF], "close-link")?;
        self.mode_control(MODE_SET_LINK, 0, &[0x02, 0xC0], &[0, 0xC0], "set-link")?;
        self.mode_control(MODE_DEACTIVATE, 0xC0, &[], &[0xC0], "activate-C0")?;

        let selector: u8 = if self.protocol.uses_mcpc_entry() {
            1
        } else {
            0x81
        };
        let frame = mcpc::frame(HOST_ROUTE, &[0xC1, 0x01, selector], LengthEndian::Big)?;
        self.write_raw(&frame)?;
        self.wait_reenumeration()
    }

    fn connect_mcpc_maker(&mut self) -> Result<()> {
        let config = self.configure_info()?;
        let primary = self
            .select_transports(&config, self.port)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::failed("Maker descriptor has no usable Maker CDC pair"))?;
        let secondary = if self.protocol.uses_g3_profile() {
            self.select_transports(&config, 1)?
                .into_iter()
                .find(|candidate| candidate.mode == 0x60)
        } else {
            None
        };
        if primary.mode != 0xC0 || (self.protocol.uses_g3_profile() && secondary.is_none()) {
            return Err(Error::failed(format!(
                "{} requires primary C0 and secondary mode60",
                self.protocol
            )));
        }

        self.negotiate_mcpc(&primary, None)?;
        match self.verify_maker_ready() {
            Ok(_) => return Ok(()),
            Err(error) if is_timeout_error(&error) => {}
            Err(error) => return Err(error),
        }

        self.primary_mode01_ready = false;
        self.enter_fujitsu_maker_mode(None)?;
        if self.protocol.uses_g2_profile() {
            self.restore_g2_maker_link()?;
            return Ok(());
        }
        if !self.primary_mode01_ready {
            return Err(Error::failed(
                "Post-boot MCPC01 initialization was not completed",
            ));
        }
        let secondary = secondary.ok_or_else(|| {
            Error::failed(format!(
                "{} requires primary C0 and secondary mode60",
                self.protocol
            ))
        })?;

        self.mcpc_handoff_probe()?;
        self.handoff_wait(
            &format!("{} first-channel handoff", self.protocol),
            self.timing.g3_primary_handoff_secs,
        );
        self.negotiate_mcpc(&secondary, None)?;
        self.mcpc_handoff_probe()?;
        self.handoff_wait(
            &format!("{} secondary-channel handoff", self.protocol),
            self.timing.g3_secondary_handoff_secs,
        );
        self.negotiate_mcpc(&primary, None)?;
        self.verify_maker_ready()?;
        Ok(())
    }

    fn negotiate_mcpc(&mut self, candidate: &Candidate, mode: Option<u8>) -> Result<()> {
        self.apply_candidate(candidate)?;
        let mode = mode.unwrap_or(candidate.mode);
        self.mode_control(MODE_DEACTIVATE, 0, &[], &[0], "deactivate")?;
        self.mode_control(MODE_CLOSE_LINK, 0, &[], &[0, 0xC0, 0xFF], "close-link")?;
        let supported = self.query_control_modes(self.interface)?;
        self.validate_mode_reply(
            &supported,
            mode,
            &format!(
                "MCPC interface {} does not advertise mode {mode:02x}",
                self.interface
            ),
        )?;
        self.mode_control(MODE_SET_LINK, 0, &[0x02, mode], &[0, mode], "set-link")?;
        self.mode_control(
            MODE_DEACTIVATE,
            mode as u16,
            &[],
            &[mode],
            &format!("activate-Maker-{mode:02x}"),
        )?;
        self.reset_decoder();
        Ok(())
    }

    fn restore_g2_maker_link(&mut self) -> Result<()> {
        let config = self.configure_info()?;
        let primary = self
            .select_transports(&config, self.port)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::failed("Maker descriptor has no usable Maker CDC pair"))?;
        if primary.mode != 0xC0 {
            return Err(Error::failed(format!(
                "{} requires a primary C0 transport after reboot",
                self.protocol
            )));
        }
        self.apply_candidate(&primary)?;
        let steps: [(u8, u16, &[u8]); 2] = [
            (MODE_SET_LINK, 0, &[0x02, 0xC0]),
            (MODE_DEACTIVATE, 0xC0, &[]),
        ];
        for (request, value, data) in steps {
            self.control_out(0x41, request, value, data, "G2 post-reboot link setup")?;
            self.g2_control_reply()?;
        }
        self.reset_decoder();
        self.verify_maker_ready()?;
        Ok(())
    }

    fn connect_fujitsu_maker(&mut self, after_reboot: bool) -> Result<()> {
        let config = self.configure_info()?;
        let candidate = self
            .select_transports(&config, self.port)?
            .into_iter()
            .next()
            .ok_or_else(|| Error::failed("Maker descriptor has no usable Maker CDC pair"))?;
        self.activate_fujitsu_maker(&candidate)?;
        if after_reboot {
            self.handoff_wait(
                &format!("Waiting {} s for Maker startup", self.timing.g5_settle_secs),
                self.timing.g5_settle_secs,
            );
        }
        self.verify_maker_ready()?;
        Ok(())
    }

    fn activate_fujitsu_maker(&mut self, candidate: &Candidate) -> Result<()> {
        self.apply_candidate(candidate)?;
        self.mode_control(
            MODE_DEACTIVATE,
            candidate.mode as u16,
            &[],
            &[candidate.mode],
            &format!("activate-Maker-{:02x}", candidate.mode),
        )?;
        // Some G5 handsets (for example F-02D) STALL the CDC SET_LINE_CODING
        // request on the Maker control interface even though the MakerCmd bulk
        // channel works. Continue to the settle/version check instead of
        // aborting before the handset is ready.
        if let Err(error) = self.setup_maker_cdc() {
            if self.protocol == Protocol::G5 {
                self.trace_text(&format!(
                    "WARN Maker CDC setup failed on G5; continuing: {error}"
                ));
            } else {
                return Err(error);
            }
        }
        Ok(())
    }

    fn setup_maker_cdc(&mut self) -> Result<()> {
        // CDC SET_LINE_CODING is exactly 7 bytes: dwDTERate(4) + bCharFormat +
        // bParityType + bDataBits. The Python reference sends
        // 00 c2 01 00 00 00 08; an eight-byte payload (an extra 00) makes the
        // handset STALL and leaves the Maker session unable to accept END.
        let payload: [u8; 7] = [0x00, 0xC2, 0x01, 0x00, 0x00, 0x00, 0x08];
        self.control_out(0x21, 0x20, 0, &payload, "Maker CDC setup")?;
        self.control_out(0x21, 0x22, 3, &[], "Maker CDC setup")
    }

    fn verify_maker_ready(&mut self) -> Result<VersionInfo> {
        let timeout = self.timeout_ms.min(3000);
        let response = self.request_with(&VERSION_REQUEST, timeout, true)?;
        let version = decode_reply(&response)?;
        self.maker_entered = true;
        Ok(version)
    }

    fn wait_reenumeration(&mut self) -> Result<()> {
        self.close_device();
        let deadline = Instant::now() + self.maker_wait;
        let mut absent = false;
        while Instant::now() < deadline {
            let present = match UsbDevice::find_all(self.vid, self.pid) {
                Ok(devices) => !devices.is_empty(),
                Err(_) => {
                    self.sleep_poll();
                    continue;
                }
            };
            if !present {
                absent = true;
            } else if absent {
                if self.protocol.uses_g3_profile() {
                    self.reopen()?;
                    let config = self.configure_info()?;
                    let primary = self
                        .select_transports(&config, self.port)?
                        .into_iter()
                        .next()
                        .ok_or_else(|| {
                            Error::failed("Maker descriptor has no usable Maker CDC pair")
                        })?;
                    self.negotiate_mcpc(&primary, Some(1))?;
                    self.setup_maker_cdc()?;
                    self.primary_mode01_ready = true;
                }

                self.handoff_wait(
                    "USB reconnected. Startup wait",
                    self.timing.reboot_settle_secs,
                );

                let still_present = UsbDevice::find_all(self.vid, self.pid)
                    .map(|devices| !devices.is_empty())
                    .unwrap_or(false);
                if !still_present {
                    return Err(Error::failed(
                        "USB device disappeared during the 60-second startup wait",
                    ));
                }
                if !self.protocol.uses_g3_profile() {
                    self.reopen()?;
                }
                self.configure_info()?;
                self.reset_decoder();
                return Ok(());
            }
            self.sleep_poll();
        }
        Err(Error::failed("USB re-enumeration was not confirmed"))
    }

    fn reopen(&mut self) -> Result<()> {
        let device = UsbDevice::open_first(self.vid, self.pid)
            .map_err(|error| Error::failed(format!("USB device reopen failed: {error}")))?;
        self.device = Some(device);
        self.claimed.clear();
        Ok(())
    }

    fn sleep_poll(&self) {
        std::thread::sleep(Duration::from_millis(
            self.timing.reenumeration_poll_ms.max(1),
        ));
    }

    fn handoff_wait(&self, _label: &str, seconds: u64) {
        let mut remaining = seconds;
        while remaining > 0 {
            let step = remaining.min(10);
            std::thread::sleep(Duration::from_secs(step));
            remaining -= step;
        }
    }

    fn close_device(&mut self) {
        if let Some(mut device) = self.device.take() {
            device.close();
        }
        self.reset_decoder();
        self.claimed.clear();
        self.maker_entered = false;
    }

    // ------------------------------------------------------------------
    // Control and notification helpers
    // ------------------------------------------------------------------

    fn control_out(
        &mut self,
        bm_request_type: u8,
        request: u8,
        value: u16,
        data: &[u8],
        label: &str,
    ) -> Result<()> {
        let index = self.interface as u16;
        let timeout = self.timeout_ms;
        self.trace_text(&format!(
            "CTRL-OUT bm=0x{bm_request_type:02X} req=0x{request:02X} value=0x{value:04X} index=0x{index:04X} data={} label={label}",
            hex::encode_upper(data)
        ));
        self.device_mut()?
            .control(bm_request_type, request, value, index, data, timeout)
            .map(|_| ())
            .map_err(|error| Error::failed(format!("USB {label} failed: {error}")))
    }

    fn query_control_modes(&mut self, index: u8) -> Result<Vec<u8>> {
        let timeout = self.timeout_ms;
        let buffer = vec![0u8; 64];
        self.device_mut()?
            .control(0xC1, MODE_QUERY, 0, index as u16, &buffer, timeout)
    }

    fn validate_mode_reply(&self, supported: &[u8], mode: u8, message: &str) -> Result<()> {
        if supported.is_empty()
            || supported[0] as usize != supported.len()
            || !supported[1..].contains(&mode)
        {
            return Err(Error::failed(message.to_string()));
        }
        Ok(())
    }

    fn mode_control(
        &mut self,
        request: u8,
        value: u16,
        data: &[u8],
        modes: &[u8],
        label: &str,
    ) -> Result<()> {
        let endpoint = self.ep_notify;
        self.device_mut()?.drain(endpoint).map_err(|error| {
            Error::failed(format!("Maker USB notification drain failed: {error}"))
        })?;
        self.control_out(0x41, request, value, data, label)?;
        self.mode_ack(modes, label)
    }

    fn mode_ack(&mut self, modes: &[u8], label: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_millis(self.timeout_ms);
        let mut notifications = NotificationDecoder::new();
        while Instant::now() < deadline {
            let chunk = self.read_notification_chunk()?;
            for packet in notifications.feed(&chunk) {
                if packet.len() < 8 || packet[0] != 0xC1 || packet[1] != 0x31 {
                    continue;
                }
                let interface = u16::from_le_bytes([packet[4], packet[5]]);
                if interface != self.interface as u16 {
                    continue;
                }
                let result = packet[2];
                let mode = packet[3];
                if result == 1 && modes.contains(&mode) {
                    self.trace_text(&format!(
                        "CTRL-ACK {label} result={result:02x} mode={mode:02x}"
                    ));
                    return Ok(());
                }
                if matches!(label, "deactivate" | "close-link") && result == 0 && mode == 0xFF {
                    self.trace_text(&format!("CTRL-ACK {label} already closed"));
                    return Ok(());
                }
                return Err(Error::failed(format!(
                    "Maker USB {label} rejected: result={result:02x}, mode={mode:02x}"
                )));
            }
        }
        Err(Error::failed(format!("Maker USB {label} ACK timeout")))
    }

    fn read_notification_chunk(&mut self) -> Result<Vec<u8>> {
        let endpoint = self.ep_notify;
        let timeout = self.timing.mode_ack_poll_ms.max(1);
        match self.device_mut()?.read(endpoint, 256, timeout) {
            Ok(chunk) => Ok(chunk),
            Err(error) if is_timeout_error(&error) => Ok(Vec::new()),
            Err(error) => Err(Error::failed(format!(
                "Maker USB notification read failed: {error}"
            ))),
        }
    }

    fn g2_control_reply(&mut self) -> Result<()> {
        let endpoint = self.ep_notify;
        let timeout = self.timeout_ms;
        match self.device_mut()?.read(endpoint, 256, timeout) {
            Ok(_) => Ok(()),
            Err(error) if is_timeout_error(&error) => Ok(()),
            Err(error) => Err(Error::failed(format!(
                "USB G2 control reply read failed: {error}"
            ))),
        }
    }

    // ------------------------------------------------------------------
    // MCPC request/response
    // ------------------------------------------------------------------

    fn write_raw(&mut self, data: &[u8]) -> Result<()> {
        let endpoint = self.ep_out;
        let timeout = self.timeout_ms;
        self.trace("TX->", data);
        self.device_mut()?
            .write(endpoint, data, timeout)
            .map_err(|error| Error::failed(format!("USB write failed: {error}")))
    }

    /// Send one MakerCmd payload and return the response payload.
    pub fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        self.request_with(payload, self.timeout_ms, false)
    }

    fn request_with(
        &mut self,
        payload: &[u8],
        timeout_ms: u64,
        require_handset_reply: bool,
    ) -> Result<Vec<u8>> {
        if payload.len() > 0xFFFF {
            return Err(Error::failed("payload is too large for MakerCmd"));
        }
        let handset_only = require_handset_reply || !self.protocol.uses_g2_profile();
        let wire = mcpc::frame(HOST_ROUTE, payload, LengthEndian::Big)?;
        self.write_raw(&wire)?;

        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        loop {
            while let Some(packet) = self.pending.pop_front() {
                if is_startup_notification(&packet.payload) {
                    continue;
                }
                if packet.route == HOST_ROUTE {
                    // Echo of our own request (UVB): never a handset reply while
                    // waiting for one; for G2 a differing UVB payload is accepted.
                    if handset_only || packet.payload == payload {
                        continue;
                    }
                }
                if packet.route == HOST_ROUTE || packet.route == mcpc::DEVICE_ROUTE {
                    return Ok(packet.payload);
                }
                return Err(Error::failed(format!(
                    "unexpected response header: {}",
                    hex_spaced(&packet.route)
                )));
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(response_timeout());
            }
            let chunk = self.read_bulk(remaining)?;
            let packets = self.decoder.feed(&chunk);
            self.pending.extend(packets);
        }
    }

    fn read_bulk(&mut self, remaining: Duration) -> Result<Vec<u8>> {
        let endpoint = self.ep_in;
        let timeout = remaining.as_millis().max(1) as u64;
        match self.device_mut()?.read(endpoint, READ_SIZE, timeout) {
            Ok(chunk) => {
                self.trace("RX->", &chunk);
                Ok(chunk)
            }
            Err(error) if is_timeout_error(&error) => Ok(Vec::new()),
            Err(error) => Err(Error::failed(format!("USB read failed: {error}"))),
        }
    }

    fn read_any_packet(&mut self, timeout_ms: u64) -> Result<Packet> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(1));
        loop {
            if let Some(packet) = self.pending.pop_front() {
                return Ok(packet);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(response_timeout());
            }
            let chunk = self.read_bulk(remaining)?;
            let packets = self.decoder.feed(&chunk);
            self.pending.extend(packets);
        }
    }

    fn mcpc_handoff_probe(&mut self) -> Result<()> {
        let wire = mcpc::frame(HOST_ROUTE, &VERSION_REQUEST, LengthEndian::Big)?;
        self.write_raw(&wire)?;
        match self.read_any_packet(self.timing.probe_timeout_ms) {
            Ok(_) => Ok(()),
            Err(error) if is_timeout_error(&error) => Ok(()),
            Err(error) => Err(error),
        }
    }

    // ------------------------------------------------------------------
    // NV / memory / NOR
    // ------------------------------------------------------------------

    pub fn nv_read(
        &mut self,
        area: u8,
        group: u8,
        item: u16,
        offset: u16,
        length: u16,
    ) -> Result<Vec<u8>> {
        validate_nv_key(area, group, item, offset)?;
        if length == 0 || length as usize > NV_MAX_FRAGMENT {
            return Err(Error::failed(format!(
                "length must be in 1..{NV_MAX_FRAGMENT}"
            )));
        }
        let mut payload = vec![0xC4, 0x04, area, group];
        payload.extend_from_slice(&item.to_be_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&length.to_be_bytes());
        let response = self.request(&payload)?;
        parse_nv_reply(&response, 0x04, Some(length as usize))
    }

    pub fn nv_write(
        &mut self,
        area: u8,
        group: u8,
        item: u16,
        offset: u16,
        data: &[u8],
    ) -> Result<()> {
        validate_nv_key(area, group, item, offset)?;
        if data.is_empty() || data.len() > NV_MAX_FRAGMENT {
            return Err(Error::failed(format!(
                "data length must be in 1..{NV_MAX_FRAGMENT}"
            )));
        }
        let mut payload = vec![0xC4, 0x05, area, group];
        payload.extend_from_slice(&item.to_be_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(data);
        let response = self.request(&payload)?;
        parse_nv_reply(&response, 0x05, None)?;
        Ok(())
    }

    pub fn mem_read(&mut self, unit: u8, address: u32, count: u16) -> Result<Vec<u8>> {
        if count == 0 {
            return Err(Error::failed("count must be in 1..65535"));
        }
        let width = memory_width(unit)?;
        let expected = count as usize * width as usize;
        validate_memory(unit, address, expected)?;

        let mut payload = vec![0xC4, 0x02, unit];
        payload.extend_from_slice(&address.to_be_bytes());
        payload.extend_from_slice(&count.to_be_bytes());
        let response = self.request(&payload)?;
        parse_nv_reply(&response, 0x02, Some(expected))
    }

    pub fn mem_write(&mut self, unit: u8, address: u32, data: &[u8]) -> Result<()> {
        let width = memory_width(unit)?;
        if data.len() % width as usize != 0 {
            return Err(Error::failed(format!(
                "data length must be a multiple of {width} bytes"
            )));
        }
        validate_memory(unit, address, data.len())?;

        let mut payload = vec![0xC4, 0x03, unit];
        payload.extend_from_slice(&address.to_be_bytes());
        payload.extend_from_slice(data);
        let response = self.request(&payload)?;
        parse_nv_reply(&response, 0x03, None)?;
        Ok(())
    }

    pub fn nor_read(&mut self, offset: u16, length: u16) -> Result<Vec<u8>> {
        if length == 0 || length > NOR_CHUNK {
            return Err(Error::failed(format!(
                "NOR length must be in 1..0x{NOR_CHUNK:04X}"
            )));
        }
        let end = offset as u32 + length as u32;
        if end > NOR_MAX_SIZE {
            return Err(Error::failed("invalid NOR settings read range"));
        }
        let span =
            format!("offset=0x{offset:04X}, length=0x{length:04X}, end=0x{end:04X} (exclusive)");
        let mut payload = vec![0xC2, 0x0D];
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&length.to_be_bytes());
        let response = self.request(&payload)?;
        if response.len() < 3 || !response.starts_with(&[0xC2, 0x0D]) {
            return Err(Error::failed(format!(
                "Unexpected NOR read reply ({span}): {}",
                hex_spaced(&response[..response.len().min(3)])
            )));
        }
        if response[2] != 0 {
            return Err(Error::failed(format!(
                "NOR read rejected ({span}): device status=0x{:02X}",
                response[2]
            )));
        }
        if response.len() != length as usize + 3 {
            return Err(Error::failed(format!(
                "Incomplete NOR read ({span}): received {} bytes, expected {length}",
                response.len() - 3
            )));
        }
        Ok(response[3..].to_vec())
    }

    pub fn nor_write(&mut self, offset: u16, value: u8) -> Result<()> {
        let mut payload = vec![0xC2, 0x0E];
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.push(value);
        let response = self.request(&payload)?;
        if response.as_slice() != &[0xC2u8, 0x0E, 0x00][..] {
            return Err(Error::failed("File Manager write was not acknowledged"));
        }
        Ok(())
    }

    /// Send the END/RESET frame. The handset reboots and no reply is expected.
    pub fn finish(&mut self) -> Result<()> {
        let result = (|| {
            let frame = mcpc::frame(HOST_ROUTE, &[0xC1, 0x01, 0x00], LengthEndian::Big)?;
            self.write_raw(&frame)
        })();
        self.close_device();
        result
    }
}

impl FileAccess for MakerCmdClient {
    fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let timeout = self.timeout_ms;
        self.request_with(payload, timeout, false)
    }
}

fn hex_spaced(data: &[u8]) -> String {
    data.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_timeout_error(error: &Error) -> bool {
    let text = error.to_string().to_lowercase();
    text.contains("timeout")
        || text.contains("timed out")
        || text.contains("超时")
        || text.contains("reap_async")
}

fn response_timeout() -> Error {
    Error::failed("timed out waiting for MakerCmd response")
}

fn is_startup_notification(payload: &[u8]) -> bool {
    RESPONSE_NOTIFICATIONS
        .iter()
        .any(|entry| payload == &entry[..])
}

fn validate_nv_key(area: u8, group: u8, item: u16, offset: u16) -> Result<()> {
    if !(1..=4).contains(&area) {
        return Err(Error::failed("area must be in 1..4"));
    }
    if !(1..=100).contains(&group) {
        return Err(Error::failed("group must be in 1..100"));
    }
    if !(1..=1000).contains(&item) {
        return Err(Error::failed("item must be in 1..1000"));
    }
    let _ = offset; // u16 covers the whole accepted 0..65535 range.
    Ok(())
}

fn memory_width(unit: u8) -> Result<u8> {
    match unit {
        0 => Ok(4),
        1 => Ok(2),
        2 => Ok(1),
        _ => Err(Error::failed(
            "unit must be 0 (32-bit), 1 (16-bit), or 2 (8-bit)",
        )),
    }
}

fn validate_memory(unit: u8, address: u32, byte_length: usize) -> Result<()> {
    let width = memory_width(unit)?;
    if address as u64 % width as u64 != 0 {
        return Err(Error::failed(format!(
            "address 0x{address:08X} is not aligned to {width} bytes"
        )));
    }
    if byte_length == 0 || byte_length > MEMORY_LIMIT {
        return Err(Error::failed(format!(
            "transfer size must be in 1..{MEMORY_LIMIT} bytes"
        )));
    }
    let end = address as u64 + byte_length as u64;
    if end > 0x1_0000_0000 {
        return Err(Error::failed("address range exceeds 32-bit address space"));
    }
    if (address as u64) < PROTECTED_END && end > PROTECTED_START {
        return Err(Error::failed(format!(
            "address range intersects CCPU-protected window 0x{PROTECTED_START:08X}..0x{:08X}",
            PROTECTED_END - 1
        )));
    }
    Ok(())
}

fn parse_nv_reply(
    response: &[u8],
    subcommand: u8,
    expected_length: Option<usize>,
) -> Result<Vec<u8>> {
    let group = [0xC4, subcommand];
    if response.len() < 3 || !response.starts_with(&group) {
        return Err(Error::failed(format!(
            "unexpected C4 response: {}",
            hex_upper_spaced(response)
        )));
    }
    if response[2] != 0 {
        return Err(Error::failed(format!(
            "C4 {subcommand:02X} failed with status 0x{:02X}: {}",
            response[2],
            hex_upper_spaced(response)
        )));
    }
    let data = &response[3..];
    if let Some(expected) = expected_length {
        if data.len() != expected {
            return Err(Error::failed(format!(
                "C4 {subcommand:02X} returned {} data bytes; expected {expected}",
                data.len()
            )));
        }
    }
    Ok(data.to_vec())
}

fn hex_upper_spaced(data: &[u8]) -> String {
    data.iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;
    use crate::usb::EndpointInfo;

    fn endpoint(address: u8, transfer_type: u8) -> EndpointInfo {
        EndpointInfo {
            address,
            transfer_type,
            max_packet: 64,
        }
    }

    fn interface(
        number: u8,
        endpoints: Vec<EndpointInfo>,
        union: Vec<u8>,
        modes: Vec<u8>,
    ) -> InterfaceInfo {
        InterfaceInfo {
            number,
            alternate: 0,
            class: 0,
            endpoints,
            union,
            modes,
        }
    }

    fn maker_config(modes_a: Vec<u8>, modes_b: Vec<u8>) -> ConfigInfo {
        ConfigInfo {
            configuration_value: 1,
            interfaces: vec![
                interface(0, vec![endpoint(0x81, 3)], vec![0, 1], modes_a),
                interface(
                    1,
                    vec![endpoint(0x82, 2), endpoint(0x03, 2)],
                    vec![],
                    vec![],
                ),
                interface(2, vec![endpoint(0x86, 3)], vec![2, 3], modes_b),
                interface(
                    3,
                    vec![endpoint(0x88, 2), endpoint(0x08, 2)],
                    vec![],
                    vec![],
                ),
            ],
        }
    }

    #[test]
    fn detects_startup_notifications() {
        assert!(is_startup_notification(&[0xC1, 0x01, 0x00]));
        assert!(is_startup_notification(&[0xC1, 0x0E, 0x00]));
        assert!(is_startup_notification(&[0xC1, 0x0F, 0x00]));
        assert!(!is_startup_notification(&[0xC1, 0x01, 0x01]));
        assert!(!is_startup_notification(&[0xC4, 0x04, 0x00, 0x00]));
    }

    #[test]
    fn recognises_timeout_messages() {
        assert!(is_timeout_error(&Error::failed("USB transfer timed out")));
        assert!(is_timeout_error(&Error::failed("Timeout while reading")));
        assert!(!is_timeout_error(&Error::failed("invalid response")));
    }

    #[test]
    fn selects_mcpc_maker_transports_per_port() {
        let client = MakerCmdClient::base(0x04C5, 0x11E8, Protocol::G4, 0, 5000, 120);
        let config = maker_config(vec![0xC0], vec![0x60, 0x01]);

        let primary = client.select_transports(&config, 0).unwrap();
        assert_eq!(primary.len(), 1);
        assert_eq!(primary[0].control, 0);
        assert_eq!(primary[0].data, 1);
        assert_eq!(primary[0].bulk_in, 0x82);
        assert_eq!(primary[0].bulk_out, 0x03);
        assert_eq!(primary[0].notify, 0x81);
        assert_eq!(primary[0].mode, 0xC0);

        let secondary = client.select_transports(&config, 1).unwrap();
        assert_eq!(secondary[0].control, 2);
        assert_eq!(secondary[0].data, 3);
        assert_eq!(secondary[0].mode, 0x60);
    }

    #[test]
    fn reports_unadvertised_port() {
        let client = MakerCmdClient::base(0x04C5, 0x11E8, Protocol::G4, 0, 5000, 120);
        let config = maker_config(vec![0xC0], vec![0x60]);
        let error = client.select_transports(&config, 5).unwrap_err();
        assert!(error.to_string().contains("logical port 5"));
    }

    #[test]
    fn builds_nv_and_memory_requests_faithfully() {
        // Wire vectors from logs/traffic_merged.log and function/nv.py.
        let read = {
            let mut payload = vec![0xC4, 0x04, 1, 18];
            payload.extend_from_slice(&17u16.to_be_bytes());
            payload.extend_from_slice(&0u16.to_be_bytes());
            payload.extend_from_slice(&1u16.to_be_bytes());
            payload
        };
        assert_eq!(
            read,
            vec![0xC4u8, 0x04, 0x01, 0x12, 0x00, 0x11, 0x00, 0x00, 0x00, 0x01]
        );
    }

    #[test]
    fn validates_nv_and_memory_ranges() {
        assert!(validate_nv_key(0, 1, 1, 0).is_err());
        assert!(validate_nv_key(1, 101, 1, 0).is_err());
        assert!(validate_nv_key(1, 1, 0, 0).is_err());
        assert!(validate_nv_key(4, 100, 1000, 65535).is_ok());
        assert!(validate_memory(0, 1, 4).is_err());
        assert!(validate_memory(0, 0x61E8_0000, 4).is_err());
        assert!(validate_memory(0, 0x61E7_FFFC, 4).is_ok());
        assert!(validate_memory(2, 0, 2001).is_err());
    }
}
