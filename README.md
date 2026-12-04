# MoapSTool-rs

> 中文文档：[README.zh-CN.md](README.zh-CN.md)

A Rust rewrite of [MoapSTool](https://github.com/lazybri/MoapSTool), the CLI for
Sharp and Fujitsu **MOAP(Symbian)** feature phones.

The rewrite uses a pure-Rust USB backend (`nusb`), so no system libusb is
required, and it targets Windows, macOS and Linux with statically linked Rust
dependencies.

## Status

Feature parity with the Python reference is implemented across:

- Fujitsu Maker entry/finish, version, raw, NV/memory, debug flag, filesystem
  and resumable `systemdump`.
- Sharp Maker/FJMaker/SHEDL, finish, version, raw, NV, debug flag, production
  flag and F950 filesystem operations.
- Symbian PDTF: devices, backup, unpack, inspect, build, prepare-restore,
  restore, reset, finish and offline `cpsencode`/`cpsdecode`.
- MISTY1 and the Symbian CP container in pure Rust.

The Python reference lives at `../MoapSTool` (upstream `saga0324/MoapSTool`);
its `README.md`, `.context/` notes and `logs/traffic_merged.log` are the
behavioural source of truth.

## Build

```bash
cargo build --release
```

### Static-link matrix

| Platform | Target | Linking |
|---|---|---|
| Windows x64 | `x86_64-pc-windows-msvc` | static CRT; no VC++ redist, no MinGW runtime DLLs |
| Linux x64 | `x86_64-unknown-linux-musl` | fully static ELF (`static-pie`, no `NEEDED`) |
| macOS arm64 | `aarch64-apple-darwin` | Rust deps static; `libSystem` is the unavoidable system library |
| macOS x64 | `x86_64-apple-darwin` | same as above |

Static flags live in `.cargo/config.toml`; CI builds each target on a native
runner (`.github/workflows/release.yml`).

Local Linux cross-build from Windows (verified with `rust-lld`):

```bash
LLD="$HOME/.rustup/toolchains/stable-x86_64-pc-windows-gnu/lib/rustlib/x86_64-pc-windows-gnu/bin/rust-lld.exe"
RUSTFLAGS="-C linker=$LLD -C linker-flavor=ld.lld" \
  cargo build --release --target x86_64-unknown-linux-musl
```

macOS cannot produce a fully static Mach-O because Apple does not support static
linking of libc/`libSystem`; the binary carries no third-party dylibs.

## Usage

```bash
moapstool --help
moapstool fujitsu maker --vid 0x04C5 --pid 0x11E8 --protocol G4 --port 0
moapstool fujitsu nv read 1 18 17 0 1 --vid 0x04C5 --pid 0x11E8 --protocol G4
moapstool fujitsu nv dump --table-address 0x60A67748 --table-count 1140 \
  --output dumps/f01c-nv --vid 0x04C5 --pid 0x11E8 --protocol G4
moapstool fujitsu finish --vid 0x04C5 --pid 0x11E8 --protocol G4
moapstool sharp pdtf cpsdecode data.cp --model SH07F --id KEITAIWORLD --output plain.bin
```

`--savelog` / `-savelog` may appear anywhere on the command line and writes
UTF-8 diagnostic logs; destructive operations require an explicit `--yes`.

## Device requirements

- **Windows**: bind WinUSB to the phone with Zadig. `nusb` talks to WinUSB
  directly; no libusb DLL is needed.
- **Linux**: the kernel driver must not claim the interface; grant `usbfs`
  access (udev rule or appropriate permissions).
- **macOS**: no driver installation; the terminal needs USB access permission.

## License

GPL-3.0-or-later, matching the upstream Python project.
