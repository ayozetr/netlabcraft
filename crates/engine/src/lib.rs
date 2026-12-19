//! NetLabCraft L5: the session and its commands.
//!
//! **Everything is a command.** A [`Session`] holds the lab ([`Topology`]), the simulator and
//! one console per device; every user-visible action is a command in [`catalog`] with an id
//! (`device.add`, `cli.exec`, `net.ping`…), a label, a menu path and JSON parameters. The UI,
//! the CLI app and the MCP server all drive the same [`Session::execute`].
//!
//! Never crash: commands return errors, and a panic that escapes one is caught and the lab
//! restored ([`Session::execute`]).
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::unimplemented, clippy::todo, clippy::unreachable)]

use std::collections::BTreeMap;

use netlabcraft_ios::Cli;
use netlabcraft_model::Topology;
use netlabcraft_sim::Sim;
use serde_json::Value;

mod aaa;
pub mod activity;
pub mod automation;
mod board;
pub mod catalog;
mod cellular;
mod closet;
mod cmd;
mod controller;
mod dialup;
mod dot1x;
mod envs;
mod families;
mod hardware;
pub mod home;
mod hostapps;
pub mod images;
pub mod instructor;
mod iot;
mod netconf;
mod netflow;
mod pdu;
mod pictures;
mod pppoe;
pub mod settings;
mod traffic;
mod usb;
mod voice;
mod vpnclient;

pub mod sample;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_aaa;
#[cfg(test)]
mod tests_bgp;
#[cfg(test)]
mod tests_cell;
#[cfg(test)]
mod tests_closet;
#[cfg(test)]
mod tests_debug;
#[cfg(test)]
mod tests_dialup;
#[cfg(test)]
mod tests_dot1x;
#[cfg(test)]
mod tests_dot1x_modes;
#[cfg(test)]
mod tests_dot1x_wired;
#[cfg(test)]
mod tests_envcustom;
#[cfg(test)]
mod tests_envs;
#[cfg(test)]
mod tests_families;
#[cfg(test)]
mod tests_hostapps;
#[cfg(test)]
mod tests_instructor;
#[cfg(test)]
mod tests_lang;
#[cfg(test)]
mod tests_netflow;
#[cfg(test)]
mod tests_octal;
#[cfg(test)]
mod tests_parts;
#[cfg(test)]
mod tests_pictures;
#[cfg(test)]
mod tests_placephysics;
#[cfg(test)]
mod tests_pppoe;
#[cfg(test)]
mod tests_pppoe_router;
#[cfg(test)]
mod tests_proximity;
#[cfg(test)]
mod tests_reach;
#[cfg(test)]
mod tests_settings;
#[cfg(test)]
mod tests_swroute;
#[cfg(test)]
mod tests_things;
#[cfg(test)]
mod tests_track;
#[cfg(test)]
mod tests_traffic;
#[cfg(test)]
mod tests_usb;
#[cfg(test)]
mod tests_vpnclient;
#[cfg(test)]
mod tests_wifisec;

pub use catalog::{CATALOG, CommandInfo};
pub use netlabcraft_core::DeviceId;

/// Undo steps kept.
pub const MAX_UNDO: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    #[error("unknown command `{0}`")]
    UnknownCommand(String),
    #[error("{0}")]
    BadParams(String),
    #[error("{0}")]
    Failed(String),
    #[error("internal error in `{0}`; the lab was restored to its state before the command")]
    Panic(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;

impl From<netlabcraft_model::ModelError> for EngineError {
    fn from(e: netlabcraft_model::ModelError) -> Self {
        EngineError::Failed(e.to_string())
    }
}

/// A device's console: its command-line session and what it printed.
#[derive(Debug, Clone, Default)]
pub struct Console {
    pub cli: Cli,
    /// Scrollback, prompt and command lines included.
    pub log: String,
}

/// Most scrollback a console keeps.
pub const MAX_CONSOLE_LOG: usize = 256 * 1024;

impl Console {
    pub fn append(&mut self, text: &str) {
        self.log.push_str(text);
        if self.log.len() > MAX_CONSOLE_LOG {
            let cut = self.log.len() - MAX_CONSOLE_LOG / 2;
            let at = (cut..self.log.len()).find(|i| self.log.is_char_boundary(*i)).unwrap_or(self.log.len());
            self.log.drain(..at);
        }
    }
}

/// The open lab.
#[derive(Debug, Clone, Default)]
pub struct Session {
    pub topology: Topology,
    pub sim: Sim,
    pub consoles: BTreeMap<DeviceId, Console>,
    undo: Vec<Topology>,
    redo: Vec<Topology>,
    /// Changed since the last save or open.
    pub dirty: bool,
    /// Where the lab was opened from or last saved to.
    pub path: Option<String>,
    /// Bumped on every change, for views that cache.
    pub revision: u64,
    /// The lab as an activity started (when it was opened), for Reset Activity.
    pub activity_start: Option<Topology>,
    /// The cluster the workspace shows (none: the top level). A view, not part of the lab.
    pub view: Option<u32>,
    /// The workspace shows the physical view (places) instead of the logical one. A view.
    pub physical: bool,
    /// The place the physical view shows (none: the Intercity map). A view.
    pub place_view: Option<u32>,
    /// The last burst each device's Traffic Generator sent (not part of the lab).
    pub(crate) traffic: BTreeMap<DeviceId, traffic::TrafficRun>,
    /// The commands run this session (kept when a lab is opened; not part of the lab).
    pub cmd_log: settings::CommandLog,
    /// The person at the keyboard (kept when a lab is opened; not part of the lab).
    pub profile: settings::Profile,
}

impl Session {
    pub fn new() -> Session {
        Session { topology: Topology::new(), ..Session::default() }
    }

    /// Runs a command by id. A panic inside it is caught: the lab goes back to how it was, the
    /// simulator restarts, and the command fails with [`EngineError::Panic`].
    pub fn execute(&mut self, id: &str, params: Value) -> Result<Value> {
        let before = self.topology.clone();
        self.sim.set_restconf(automation::restconf);
        self.sim.set_netconf(netconf::serve);
        let undo_depth = self.undo.len();
        let mut outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cmd::run(self, id, &params)));
        // An activity's locks: what the command changed that the student may not is undone.
        if matches!(outcome, Ok(Ok(_)))
            && !instructor::LOCK_FREE.contains(&id)
            && let Some(why) = instructor::lock_violation(&before, &self.topology)
        {
            self.topology = before.clone();
            self.undo.truncate(undo_depth);
            self.sim.topology_changed(&self.topology);
            self.revision += 1;
            if let Ok(dev) = cmd::device_param(self, &params, "device")
                && self.consoles.contains_key(&dev)
            {
                let cli = self.console(dev).cli.clone();
                let prompt = netlabcraft_ios::prompt(&self.topology, dev, &cli);
                self.console(dev).append(&format!("\n% Refused: {why}.\n{prompt}"));
            }
            outcome = Ok(Err(EngineError::Failed(why)));
        }
        self.apply_sim_events();
        self.apply_pppoe_ended();
        self.apply_sla();
        self.apply_track();
        // A new cable or trunk can join switches into a VTP domain.
        if netlabcraft_sim::vtp::sync(&mut self.topology) {
            self.sim.topology_changed(&self.topology);
        }
        self.print_console_messages();
        let result = match outcome {
            Ok(r) => r,
            Err(_) => {
                log::error!("command `{id}` panicked; restoring the lab");
                self.topology = before;
                self.sim.reset();
                self.revision += 1;
                Err(EngineError::Panic(id.to_string()))
            }
        };
        let now = self.sim.now_us();
        self.cmd_log.record(id, &params, &result, now);
        result
    }

    /// Prints messages devices raised (link changes, debug output…) on their consoles, after
    /// the prompt, as a real console does.
    fn print_console_messages(&mut self) {
        for dev in self.sim.console_pending() {
            let msgs = self.sim.take_console(dev);
            let monitor = self.sim.take_monitor(dev);
            if self.topology.device(dev).is_none_or(|d| d.kind.is_host()) {
                continue;
            }
            if !msgs.is_empty() {
                let con = self.console(dev);
                let cli = con.cli.clone();
                let prompt = netlabcraft_ios::prompt(&self.topology, dev, &cli);
                self.console(dev).append(&format!("\n{}\n{prompt}", msgs.join("\n")));
            }
            if monitor.is_empty() {
                continue;
            }
            // `terminal monitor`: a console with a remote session open to this device and the
            // session's monitor on sees the same messages.
            let watchers: Vec<DeviceId> = self
                .consoles
                .iter()
                .filter(|(_, c)| c.cli.remote.as_ref().is_some_and(|r| r.target == dev && r.cli.monitor))
                .map(|(id, _)| *id)
                .collect();
            for w in watchers {
                let cli = self.console(w).cli.clone();
                let prompt = netlabcraft_ios::prompt(&self.topology, w, &cli);
                self.console(w).append(&format!("\n{}\n{prompt}", monitor.join("\n")));
            }
        }
    }

    /// Writes what the simulation decided into the lab: ports shut by port security, sticky
    /// addresses learned.
    fn apply_sim_events(&mut self) {
        let events = self.sim.take_events();
        if events.is_empty() {
            return;
        }
        for e in events {
            match e {
                netlabcraft_sim::PortEvent::ErrDisabled { device, port } => {
                    if let Some(p) = self.topology.device_mut(device).and_then(|d| d.ports.get_mut(port)) {
                        p.err_disabled = true;
                    }
                }
                netlabcraft_sim::PortEvent::ErrDisabledBy { device, port, cause } => {
                    if let Some(p) = self.topology.device_mut(device).and_then(|d| d.ports.get_mut(port)) {
                        p.err_disabled = true;
                        p.l2.err_cause = Some(cause);
                    }
                }
                netlabcraft_sim::PortEvent::Recovered { device, port } => {
                    if let Some(p) = self.topology.device_mut(device).and_then(|d| d.ports.get_mut(port)) {
                        p.err_disabled = false;
                        p.l2.err_cause = None;
                    }
                }
                netlabcraft_sim::PortEvent::Sticky { device, port, mac } => {
                    if let Some(ps) = self.topology.device_mut(device).and_then(|d| d.ports.get_mut(port)).and_then(|p| p.port_security.as_mut())
                        && !ps.macs.contains(&mac)
                    {
                        ps.macs.push(mac);
                    }
                }
            }
        }
        self.changed();
    }

    /// A PPPoE session its server ended (a PADT or a Terminate-Request) is dropped from the
    /// lab: the address and the gateway it gave go away with it.
    fn apply_pppoe_ended(&mut self) {
        let ended = self.sim.take_pppoe_ended();
        if ended.is_empty() {
            return;
        }
        let mut any = false;
        for (device, session) in ended {
            // A router's dialer keeps its session on the dialer itself.
            if let Some(dl) = self
                .topology
                .device_mut(device)
                .and_then(|h| h.pppoe_router.dialers.iter_mut().find(|x| x.session.as_ref().is_some_and(|s| s.session.id == session)))
            {
                dl.session = None;
                any = true;
            }
            if let Some(h) = self.topology.device_mut(device)
                && h.pppoe.session.as_ref().is_some_and(|x| x.id == session)
            {
                if let Some(p) = h.ports.first_mut() {
                    p.ip = None;
                }
                h.gateway = None;
                h.pppoe.session = None;
                any = true;
            }
        }
        if any {
            self.changed();
        }
    }

    /// Sends the IP SLA probes that are due; a changed outcome is picked up by the tracked
    /// objects that follow it (next step).
    fn apply_sla(&mut self) {
        let changed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| netlabcraft_sim::sla::step(&mut self.sim, &mut self.topology))).unwrap_or(false);
        if changed {
            self.changed();
        }
    }

    /// Moves the settled state of every tracked object along (delays included) and, when one
    /// changed, refreshes what follows it: static routes and HSRP and VRRP priorities.
    fn apply_track(&mut self) {
        let now = self.sim.now_us();
        let changed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| netlabcraft_sim::track::tick(&mut self.topology, now))).unwrap_or(false);
        if changed {
            self.changed();
        }
    }

    /// Records the current lab as an undo step (before a change).
    pub fn checkpoint(&mut self) {
        if self.undo.len() >= MAX_UNDO {
            self.undo.remove(0);
        }
        self.undo.push(self.topology.clone());
        self.redo.clear();
    }

    /// After a change: mark dirty, tell the simulator, bump the revision.
    pub fn changed(&mut self) {
        self.dirty = true;
        self.revision += 1;
        // Cellular links and addresses follow the lab (coverage, towers, the central office).
        self.topology.cell_refresh();
        self.sim.topology_changed(&self.topology);
        let ids: Vec<DeviceId> = self.topology.devices.iter().map(|d| d.id).collect();
        self.consoles.retain(|id, _| ids.contains(id));
        // Undo or a dissolve can take away the cluster being looked at.
        if self.view.is_some_and(|c| self.topology.cluster(c).is_none()) {
            self.view = None;
        }
        // Likewise the place being looked at.
        if self.place_view.is_some_and(|p| self.topology.place(p).is_none()) {
            self.place_view = None;
        }
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }

    pub fn undo(&mut self) -> bool {
        let Some(prev) = self.undo.pop() else { return false };
        self.redo.push(std::mem::replace(&mut self.topology, prev));
        self.changed();
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some(next) = self.redo.pop() else { return false };
        self.undo.push(std::mem::replace(&mut self.topology, next));
        self.changed();
        true
    }

    /// Replaces the lab (open / new): history, consoles and simulation start over.
    pub fn replace(&mut self, t: Topology, path: Option<String>) {
        let start = t.activity.is_some().then(|| t.clone());
        let mut t = t;
        t.cell_refresh();
        let (cmd_log, profile) = (std::mem::take(&mut self.cmd_log), std::mem::take(&mut self.profile));
        *self = Session { topology: t, path, revision: self.revision + 1, activity_start: start, cmd_log, profile, ..Session::default() };
        // The links as they are now are the starting point for link messages.
        self.sim.topology_changed(&self.topology);
    }

    /// The console of a device (created on first use, with its prompt).
    pub fn console(&mut self, dev: DeviceId) -> &mut Console {
        let t = &self.topology;
        self.consoles.entry(dev).or_insert_with(|| {
            let cli = Cli::default();
            let log = format!("{}{}", netlabcraft_ios::greeting(t, dev), netlabcraft_ios::prompt(t, dev, &cli));
            Console { cli, log }
        })
    }

    /// The event list as a pcap capture.
    pub fn pcap(&self) -> Vec<u8> {
        self.sim.pcap()
    }

    /// The window title's lab name.
    pub fn title(&self) -> String {
        let name = self
            .path
            .as_deref()
            .and_then(|p| std::path::Path::new(p).file_stem())
            .and_then(|s| s.to_str())
            .map_or("Untitled lab".to_string(), str::to_string);
        if self.dirty { format!("{name} •") } else { name }
    }
}
