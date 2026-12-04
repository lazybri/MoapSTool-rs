//! USB configuration-descriptor parsing and transport selection.
//!
//! This is a direct port of `parse_config` / `endpoint` / `select_transport`
//! from `protocol/mcpc/usb.py`, kept free of I/O so it can be unit tested with
//! synthetic descriptors.
//!
//! The Python reference stores CDC Union payloads and mode lists per interface
//! in nested containers. [`crate::usb::InterfaceInfo`] intentionally keeps the
//! flatter shape declared by the transport stub:
//!
//! * `union` is the concatenation of every CDC Union descriptor payload
//!   (master interface followed by its slave interfaces). Real devices expose
//!   one union per interface, for which this is identical to the reference.
//! * `modes` is the mode byte list of the `0x44` descriptor with subtype
//!   `0x11`, falling back to subtype `0x12` when no `0x11` descriptor is
//!   present. The reference keys the two subtypes separately; the common case
//!   (subtype `0x11`, `model = 0`) is preserved exactly.

use crate::error::{Error, Result};

use super::{ConfigInfo, EndpointInfo, InterfaceInfo, InterfaceSelection};

/// Intermediate row used while parsing; keeps fields that have no home in
/// [`InterfaceInfo`].
struct Pending {
    info: InterfaceInfo,
    endpoint_count: usize,
    /// Mode lists indexed by `subtype - 0x11` (0 = `0x11`, 1 = `0x12`).
    modes: [Option<Vec<u8>>; 2],
}

/// Parse a raw configuration descriptor (including its interface, endpoint,
/// CDC Union and vendor mode descriptors).
pub fn parse_config(raw: &[u8]) -> Result<ConfigInfo> {
    if raw.len() < 9 || raw[0] != 0x09 || raw[1] != 0x02 {
        return Err(Error::failed("truncated/invalid USB configuration"));
    }
    if u16::from_le_bytes([raw[2], raw[3]]) as usize != raw.len() {
        return Err(Error::failed("truncated/invalid USB configuration"));
    }

    let mut pending: Vec<Pending> = Vec::new();
    let mut current: Option<usize> = None;
    let mut offset = 0usize;
    while offset < raw.len() {
        if offset + 2 > raw.len() {
            return Err(Error::failed("trailing descriptor byte"));
        }
        let size = raw[offset] as usize;
        let kind = raw[offset + 1];
        if size < 2 || offset + size > raw.len() {
            return Err(Error::failed("invalid USB descriptor length"));
        }
        let descriptor = &raw[offset..offset + size];
        match kind {
            4 => {
                if size < 9 {
                    return Err(Error::failed("short interface descriptor"));
                }
                let number = descriptor[2];
                let alternate = descriptor[3];
                if pending
                    .iter()
                    .any(|row| row.info.number == number && row.info.alternate == alternate)
                {
                    return Err(Error::failed("duplicate interface alternate"));
                }
                pending.push(Pending {
                    info: InterfaceInfo {
                        number,
                        alternate,
                        class: descriptor[5],
                        endpoints: Vec::new(),
                        union: Vec::new(),
                        modes: Vec::new(),
                    },
                    endpoint_count: descriptor[4] as usize,
                    modes: [None, None],
                });
                current = Some(pending.len() - 1);
            }
            5 => {
                if let Some(index) = current {
                    if size < 7 {
                        return Err(Error::failed("short endpoint descriptor"));
                    }
                    pending[index].info.endpoints.push(EndpointInfo {
                        address: descriptor[2],
                        transfer_type: descriptor[3] & 3,
                        max_packet: u16::from_le_bytes([descriptor[4], descriptor[5]]),
                    });
                }
            }
            0x24 => {
                if size >= 5 && descriptor[2] == 6 {
                    if let Some(index) = current {
                        pending[index]
                            .info
                            .union
                            .extend_from_slice(&descriptor[3..]);
                    }
                }
            }
            0x44 => {
                if size >= 5 && (descriptor[2] == 0x11 || descriptor[2] == 0x12) {
                    if let Some(index) = current {
                        let slot = (descriptor[2] - 0x11) as usize;
                        pending[index].modes[slot] = Some(descriptor[4..].to_vec());
                    }
                }
            }
            _ => {}
        }
        offset += size;
    }

    let mut interfaces = Vec::with_capacity(pending.len());
    for mut row in pending {
        if row.info.endpoints.len() != row.endpoint_count {
            return Err(Error::failed("endpoint count mismatch"));
        }
        let primary = row.modes[0].take();
        let alternate = row.modes[1].take();
        row.info.modes = primary.or(alternate).unwrap_or_default();
        interfaces.push(row.info);
    }

    Ok(ConfigInfo {
        configuration_value: raw[5],
        interfaces,
    })
}

/// Return the unique endpoint address on `row` whose transfer type is
/// `transfer_type` (0 control, 1 isochronous, 2 bulk, 3 interrupt) and whose
/// direction matches `incoming`.
pub fn endpoint(row: &InterfaceInfo, transfer_type: u8, incoming: bool) -> Result<u8> {
    let mut found = None;
    let mut matches = 0usize;
    for endpoint in &row.endpoints {
        if endpoint.transfer_type == transfer_type && ((endpoint.address & 0x80 != 0) == incoming) {
            matches += 1;
            found = Some(endpoint.address);
        }
    }
    if matches != 1 {
        return Err(Error::failed("interface lacks a unique requested endpoint"));
    }
    Ok(found.expect("exactly one endpoint matched"))
}

/// Choose the control/data interfaces and endpoints for a parsed configuration.
///
/// `normal` requests the normal-mode (C0-capable) CDC Union pairing. `model`
/// mirrors the Python parameter that selected the `0x44` subtype; see the
/// module documentation for the flattening caveat.
pub fn select_transport(
    config: &ConfigInfo,
    number: u8,
    normal: bool,
    model: usize,
) -> Result<InterfaceSelection> {
    let _ = model;
    let control = config
        .interfaces
        .iter()
        .find(|row| row.number == number && row.alternate == 0)
        .ok_or_else(|| Error::failed("selected interface has no alternate 0"))?;

    let mut data = control;
    if !control.union.is_empty() {
        if control.union.len() < 2 || control.union[0] != number {
            return Err(Error::failed("ambiguous CDC Union pairing"));
        }
        let mut candidates: Vec<&InterfaceInfo> = Vec::new();
        for slave in &control.union[1..] {
            let Some(candidate) = config
                .interfaces
                .iter()
                .find(|row| row.number == *slave && row.alternate == 0)
            else {
                continue;
            };
            let incoming = candidate
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.transfer_type == 2 && endpoint.address & 0x80 != 0)
                .count();
            let outgoing = candidate
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.transfer_type == 2 && endpoint.address & 0x80 == 0)
                .count();
            if incoming == 1 && outgoing == 1 {
                candidates.push(candidate);
            }
        }
        if candidates.len() != 1 {
            return Err(Error::failed(
                "CDC Union does not identify one unique bulk data interface",
            ));
        }
        data = candidates[0];
    }

    // Python compares object identity; data and control both use alternate 0,
    // so comparing the interface numbers is equivalent.
    let data_is_control = data.number == control.number;
    if normal && (data_is_control || !control.modes.contains(&0xc0)) {
        return Err(Error::failed(
            "normal entry requires a CDC Union pair advertising model/C0",
        ));
    }

    Ok(InterfaceSelection {
        control: number,
        data: data.number,
        bulk_in: endpoint(data, 2, true)?,
        bulk_out: endpoint(data, 2, false)?,
        notify: if normal {
            Some(endpoint(control, 3, true)?)
        } else {
            None
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(parts: Vec<Vec<u8>>) -> Vec<u8> {
        let total: usize = 9 + parts.iter().map(Vec::len).sum::<usize>();
        let mut raw = vec![
            0x09,
            0x02,
            (total & 0xff) as u8,
            (total >> 8) as u8,
            0x02,
            0x01,
            0x00,
            0xc0,
            0x32,
        ];
        for part in parts {
            raw.extend_from_slice(&part);
        }
        raw
    }

    fn interface(number: u8, alternate: u8, class: u8, endpoints: u8) -> Vec<u8> {
        vec![
            0x09, 0x04, number, alternate, endpoints, class, 0x00, 0x00, 0x00,
        ]
    }

    fn endpoint(address: u8, transfer_type: u8, max_packet: u16) -> Vec<u8> {
        let [low, high] = max_packet.to_le_bytes();
        vec![0x07, 0x05, address, transfer_type, low, high, 0x00]
    }

    fn cdc_union(master: u8, slaves: &[u8]) -> Vec<u8> {
        let mut raw = vec![(4 + slaves.len()) as u8, 0x24, 0x06, master];
        raw.extend_from_slice(slaves);
        raw
    }

    fn modes(subtype: u8, modes: &[u8]) -> Vec<u8> {
        let mut raw = vec![(4 + modes.len()) as u8, 0x44, subtype, 0x01];
        raw.extend_from_slice(modes);
        raw
    }

    fn sample() -> Vec<u8> {
        config(vec![
            interface(0, 0, 0x02, 1),
            endpoint(0x81, 3, 8),
            cdc_union(0, &[1]),
            modes(0x11, &[0xc0, 0x60]),
            interface(1, 0, 0x0a, 2),
            endpoint(0x82, 2, 64),
            endpoint(0x03, 2, 64),
            modes(0x12, &[0x60, 0x01]),
        ])
    }

    #[test]
    fn parses_interfaces_endpoints_unions_and_modes() {
        let parsed = parse_config(&sample()).expect("sample parses");
        assert_eq!(parsed.configuration_value, 1);
        assert_eq!(parsed.interfaces.len(), 2);

        let control = &parsed.interfaces[0];
        assert_eq!(control.number, 0);
        assert_eq!(control.alternate, 0);
        assert_eq!(control.class, 0x02);
        assert_eq!(
            control.endpoints,
            vec![EndpointInfo {
                address: 0x81,
                transfer_type: 3,
                max_packet: 8,
            }]
        );
        assert_eq!(control.union, vec![0, 1]);
        assert_eq!(control.modes, vec![0xc0, 0x60]);

        let data = &parsed.interfaces[1];
        assert_eq!(data.number, 1);
        assert_eq!(data.class, 0x0a);
        assert_eq!(data.union, Vec::<u8>::new());
        assert_eq!(data.endpoints.len(), 2);
        assert_eq!(data.endpoints[0].address, 0x82);
        assert_eq!(data.endpoints[0].transfer_type, 2);
        assert_eq!(data.endpoints[0].max_packet, 64);
        assert_eq!(data.endpoints[1].address, 0x03);
        assert_eq!(data.modes, vec![0x60, 0x01]);
    }

    #[test]
    fn selects_cdc_union_pair_and_notify_endpoint() {
        let parsed = parse_config(&sample()).expect("sample parses");

        let selection = select_transport(&parsed, 0, false, 0).expect("selection succeeds");
        assert_eq!(
            selection,
            InterfaceSelection {
                control: 0,
                data: 1,
                bulk_in: 0x82,
                bulk_out: 0x03,
                notify: None,
            }
        );

        let selection = select_transport(&parsed, 0, true, 0).expect("normal selection");
        assert_eq!(selection.notify, Some(0x81));
        assert_eq!(selection.bulk_in, 0x82);
        assert_eq!(selection.bulk_out, 0x03);
    }

    #[test]
    fn normal_entry_requires_advertised_c0() {
        let raw = config(vec![
            interface(0, 0, 0x02, 1),
            endpoint(0x81, 3, 8),
            cdc_union(0, &[1]),
            modes(0x11, &[0x60, 0x01]),
            interface(1, 0, 0x0a, 2),
            endpoint(0x82, 2, 64),
            endpoint(0x03, 2, 64),
        ]);
        let parsed = parse_config(&raw).expect("config parses");
        let error = select_transport(&parsed, 0, true, 0).expect_err("normal is rejected");
        assert_eq!(
            error.to_string(),
            "normal entry requires a CDC Union pair advertising model/C0"
        );
        // Non-normal selection does not care about C0.
        assert!(select_transport(&parsed, 0, false, 0).is_ok());
    }

    #[test]
    fn normal_entry_rejects_control_only_interface() {
        let raw = config(vec![
            interface(0, 0, 0x02, 3),
            endpoint(0x81, 3, 8),
            endpoint(0x82, 2, 64),
            endpoint(0x03, 2, 64),
            cdc_union(0, &[0]),
            modes(0x11, &[0xc0]),
        ]);
        let parsed = parse_config(&raw).expect("config parses");
        assert!(select_transport(&parsed, 0, false, 0).is_ok());
        assert!(select_transport(&parsed, 0, true, 0).is_err());
    }

    #[test]
    fn missing_control_interface_is_rejected() {
        let parsed = parse_config(&sample()).expect("sample parses");
        assert!(select_transport(&parsed, 7, false, 0).is_err());
    }

    #[test]
    fn ambiguous_union_is_rejected() {
        let raw = config(vec![
            interface(0, 0, 0x02, 1),
            endpoint(0x81, 3, 8),
            cdc_union(0, &[1, 2]),
            interface(1, 0, 0x0a, 2),
            endpoint(0x82, 2, 64),
            endpoint(0x03, 2, 64),
            interface(2, 0, 0x0a, 2),
            endpoint(0x84, 2, 64),
            endpoint(0x05, 2, 64),
        ]);
        let parsed = parse_config(&raw).expect("config parses");
        let error = select_transport(&parsed, 0, false, 0).expect_err("union is ambiguous");
        assert_eq!(
            error.to_string(),
            "CDC Union does not identify one unique bulk data interface"
        );
    }

    #[test]
    fn union_master_must_match_interface() {
        let raw = config(vec![
            interface(0, 0, 0x02, 1),
            endpoint(0x81, 3, 8),
            cdc_union(1, &[1]),
            interface(1, 0, 0x0a, 2),
            endpoint(0x82, 2, 64),
            endpoint(0x03, 2, 64),
        ]);
        let parsed = parse_config(&raw).expect("config parses");
        let error = select_transport(&parsed, 0, false, 0).expect_err("mismatched master");
        assert_eq!(error.to_string(), "ambiguous CDC Union pairing");
    }

    #[test]
    fn rejects_invalid_total_length() {
        let mut raw = sample();
        raw[2] = raw[2].wrapping_add(1);
        assert_eq!(
            parse_config(&raw).unwrap_err().to_string(),
            "truncated/invalid USB configuration"
        );
    }

    #[test]
    fn rejects_duplicate_interface_alternate() {
        let raw = config(vec![interface(0, 0, 0x02, 1), interface(0, 0, 0x02, 1)]);
        assert_eq!(
            parse_config(&raw).unwrap_err().to_string(),
            "duplicate interface alternate"
        );
    }

    #[test]
    fn rejects_endpoint_count_mismatch() {
        let raw = config(vec![interface(0, 0, 0x02, 2), endpoint(0x81, 3, 8)]);
        assert_eq!(
            parse_config(&raw).unwrap_err().to_string(),
            "endpoint count mismatch"
        );
    }

    #[test]
    fn rejects_short_interface_descriptor() {
        let raw = config(vec![vec![0x08, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00]]);
        assert_eq!(
            parse_config(&raw).unwrap_err().to_string(),
            "short interface descriptor"
        );
    }

    #[test]
    fn rejects_short_endpoint_descriptor() {
        let raw = config(vec![
            interface(0, 0, 0x02, 1),
            vec![0x06, 0x05, 0x81, 0x03, 0x08, 0x00],
        ]);
        assert_eq!(
            parse_config(&raw).unwrap_err().to_string(),
            "short endpoint descriptor"
        );
    }

    #[test]
    fn rejects_trailing_descriptor_byte() {
        let mut parts = vec![interface(0, 0, 0x02, 0)];
        parts.push(vec![0x00]);
        let raw = config(parts);
        assert_eq!(
            parse_config(&raw).unwrap_err().to_string(),
            "trailing descriptor byte"
        );
    }

    #[test]
    fn ignores_descriptors_before_any_interface() {
        let raw = config(vec![
            cdc_union(0, &[1]),
            modes(0x11, &[0xc0]),
            interface(0, 0, 0x02, 0),
        ]);
        let parsed = parse_config(&raw).expect("config parses");
        assert_eq!(parsed.interfaces.len(), 1);
        assert!(parsed.interfaces[0].union.is_empty());
        assert!(parsed.interfaces[0].modes.is_empty());
    }
}
