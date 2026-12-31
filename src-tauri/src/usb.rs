//! USB devices this machine has not met before.
//!
//! A stick that types is a keyboard as far as the computer knows, and it can
//! type a whole attack in a second. So a new device is mentioned, and a new
//! one that says it is a keyboard is a warning. What is plugged in at the
//! first scan is taken as given.

use rusqlite::Connection;

use crate::db;
use crate::platform::{self, UsbDevice};
use crate::state::{Action, Finding, Issue, IssueKind, Severity};

const SEEN: &str = "usb-device";
const STARTED: &str = "usb-started";

fn name_of(device: &UsbDevice) -> String {
    match (device.maker.trim(), device.product.trim()) {
        ("", "") => format!("USB device {}", device.id),
        (maker, "") => format!("{maker} device"),
        ("", product) => product.to_string(),
        (maker, product) if product.contains(maker) => product.to_string(),
        (maker, product) => format!("{maker} {product}"),
    }
}

pub fn judge(conn: &Connection, devices: &[UsbDevice]) -> Vec<Finding> {
    let first = db::baseline_value(conn, STARTED, "usb").is_none();
    let mut out = Vec::new();
    for device in devices {
        if db::baseline_value(conn, SEEN, &device.key).is_some() {
            continue;
        }
        let _ = db::set_baseline_value(conn, SEEN, &device.key, &name_of(device));
        if first {
            continue;
        }
        let name = name_of(device);
        let (severity, title, why) = if device.keyboard {
            (
                Severity::Warning,
                format!("A new keyboard was connected: {name}"),
                "The computer accepts what a keyboard types as if you typed it. Sticks made to attack look like a keyboard and type commands the moment they are plugged in. If you did not just plug in a keyboard, unplug it and look at what ran: the shell history and the list of processes.",
            )
        } else {
            (Severity::Info, format!("A new USB device was connected: {name}"), "It was not there at any earlier scan.")
        };
        out.push(Finding::note(Issue {
            kind: IssueKind::HiddenActivity,
            severity,
            title,
            location: format!("USB {}", device.id),
            detail: Some(format!("{why}\n\nVendor and product: {}\nWhat it says it is: {}", device.id, device.kinds.join(", "))),
            actions: vec![Action::ignore()],
            ..Default::default()
        }));
    }
    if first {
        let _ = db::set_baseline_value(conn, STARTED, "usb", "started");
    }
    out
}

pub fn findings(conn: &Connection) -> Vec<Finding> {
    judge(conn, &platform::usb_devices())
}

/// What a USB interface class means, for the detail.
#[cfg_attr(windows, allow(dead_code))]
pub fn class_name(class: u8, subclass: u8, protocol: u8) -> &'static str {
    match (class, subclass, protocol) {
        (0x03, _, 0x01) => "keyboard",
        (0x03, _, 0x02) => "mouse",
        (0x03, _, _) => "input device",
        (0x01, _, _) => "audio",
        (0x02 | 0x0a, _, _) => "network or serial",
        (0x06, _, _) => "camera or scanner",
        (0x07, _, _) => "printer",
        (0x08, _, _) => "storage",
        (0x09, _, _) => "hub",
        (0x0b, _, _) => "smart card reader",
        (0x0e, _, _) => "video",
        (0xe0, _, _) => "wireless",
        (0xe0..=0xff, _, _) => "vendor-specific",
        _ => "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(id: &str, serial: &str, keyboard: bool) -> UsbDevice {
        UsbDevice {
            key: format!("{id}:{serial}"),
            id: id.to_string(),
            maker: "Acme".to_string(),
            product: if keyboard { "Keyboard".to_string() } else { "Stick".to_string() },
            kinds: vec![if keyboard { "keyboard" } else { "storage" }.to_string()],
            keyboard,
        }
    }

    #[test]
    fn the_first_scan_records_and_a_new_keyboard_is_a_warning() {
        let conn = db::open_memory();
        let present = vec![device("1d6b:0002", "0000:00:14.0", false)];
        assert!(judge(&conn, &present).is_empty());
        assert!(judge(&conn, &present).is_empty());

        let mut later = present.clone();
        later.push(device("05ac:0220", "", true));
        later.push(device("0781:5567", "4C53", false));
        let found = judge(&conn, &later);
        let titles: Vec<(&str, Severity)> = found.iter().map(|f| (f.issue.title.as_str(), f.issue.severity)).collect();
        assert_eq!(titles, vec![("A new keyboard was connected: Acme Keyboard", Severity::Warning), ("A new USB device was connected: Acme Stick", Severity::Info)]);
        assert!(judge(&conn, &later).is_empty());
    }

    #[test]
    fn classes_have_names() {
        assert_eq!(class_name(3, 1, 1), "keyboard");
        assert_eq!(class_name(8, 6, 80), "storage");
        assert_eq!(class_name(0xff, 0, 0), "vendor-specific");
    }

    #[test]
    fn a_name_is_made_from_what_the_device_says() {
        let mut d = device("046d:c31c", "", true);
        d.maker = "Logitech".into();
        d.product = "Logitech USB Keyboard".into();
        assert_eq!(name_of(&d), "Logitech USB Keyboard");
        d.maker = String::new();
        d.product = String::new();
        assert_eq!(name_of(&d), "USB device 046d:c31c");
    }
}
