//! Diagnostic helper: query the normal-mode `C1/61` capability through the
//! same `UsbDevice` path used by `fujitsu finish`.
//!
//! Usage: `cargo run --example c1_61 --target x86_64-pc-windows-msvc`

use moapstool::usb::UsbDevice;

fn main() -> moapstool::Result<()> {
    let devices = UsbDevice::find_all(0x04C5, 0x1284)?;
    println!("devices: {}", devices.len());
    for info in &devices {
        println!(
            "  {:04X}:{:04X} bus={} address={}",
            info.vid, info.pid, info.bus, info.address
        );
    }
    let Some(info) = devices.first() else {
        return Ok(());
    };
    let mut device = UsbDevice::open(info)?;
    let buffer = vec![0u8; 64];
    match device.control(0xC1, 0x61, 0, 0, &buffer, 5000) {
        Ok(raw) => println!("C1/61: {}", hex::encode(raw)),
        Err(error) => println!("C1/61 error: {error}"),
    }
    device.close();
    Ok(())
}
