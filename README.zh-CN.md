# MoapSTool-rs

`MoapSTool-rs` 是 [MoapSTool](https://github.com/lazybri/MoapSTool) 的 Rust 重写版，
用于夏普（Sharp）与富士通（Fujitsu）**MOAP(Symbian)** 功能机的调试、备份与解锁。

- 纯 Rust USB 后端（`nusb`），不依赖系统 libusb。
- 目标平台：Windows、Linux、macOS。
- Windows 与 Linux 提供完全静态的发布产物；macOS 不携带任何第三方动态库。
- 许可证：GPL-3.0-or-later，与原版一致。

> English README: [README.md](README.md)

---

## 功能概览

### 富士通（Fujitsu）

- `maker` / `finish`：进入/退出 Maker 模式。
- `version`：读取 MakerCmd 版本块。
- `raw`：发送原始 HEX，抓取回包。
- `nv`：CCPU NV 记录读写、整表导出、内存读写（`C4 02/03/04/05`）。
- `dbgflg`：读取/切换/还原调试标记，自动备份 NOR 设置区。
- `fs`：文件系统操作与可续传的 `Z:` 全盘 `systemdump`。
- `pdtf`：Symbian PDTF 备份、还原、重置与 CP 编解码。

### 夏普（Sharp）

- `maker` / `fjmaker` / `shedl`：进入 Maker、Fujitsu Maker 或 SHEDL 模式。
- `finish`：发送 END 并验证重启（USB 或串口）。
- `version` / `raw`：版本查询与原始报文。
- `nv`：G4/G5 CCPU NV 记录与内存读写。
- `dbgflg` / `prdflag`：调试标记与生产标记。
- `fs`：F950 文件操作（G4 仅支持 `ls`）。
- `pdtf`：Symbian PDTF 完整流程。

### 离线能力

- `pdtf cpsencode` / `cpsdecode`：Symbian CP 容器的离线编解码。
- `pdtf unpack` / `inspect` / `build` / `prepare-restore`：不接触 USB 的备份检查、重建与还原计划生成。
- MISTY1 与 CP 容器均为纯 Rust 实现。

---

## 与 Python 原版的关系

- 线缆格式、JSON 清单、备份/还原目录布局以 Python 原版为准。
- 已同步上游 `2ef03b8` 的 SH-G4 修复：
  - G4 Maker 握手使用 mode `1`（不再是 `0x81`）。
  - G4 支持 CCPU NV/内存访问（会剥掉 G5 的 CCPU 信封，只发送命令字节）。
  - G4 PDTF 使用 `--switch-selector 0x81` 与 `--require-preparation`。
  - Sharp 设备命令要求显式 `--protocol G4|G5`。
- CLI 采用 Rust 风格重新组织，不保证与 Python 命令逐字兼容；参数语义保持一致。

---

## 构建

需要 Rust stable（1.85 或更新）。项目不依赖 OpenSSL、libusb 或其他 C 库。

```bash
cargo build --release
```

### 静态链接矩阵

| 平台 | 目标三元组 | 链接方式 |
|---|---|---|
| Windows x64 | `x86_64-pc-windows-msvc` | 静态 CRT；无 VC++ 运行时、无 MinGW DLL |
| Linux x64 | `x86_64-unknown-linux-musl` | 完全静态 ELF（`static-pie`，无 `NEEDED`） |
| macOS arm64 | `aarch64-apple-darwin` | Rust 依赖静态；`libSystem` 为系统动态库 |
| macOS x64 | `x86_64-apple-darwin` | 同上 |

静态标志位于 `.cargo/config.toml`；CI 会在原生 runner 上构建四个目标：
[`.github/workflows/release.yml`](.github/workflows/release.yml)。

### Windows 静态构建（MSVC）

把 MSVC 的 `link.exe` 放到 `PATH` 最前，并设置 `LIB`：

```powershell
$msvc = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207"
$sdk  = "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0"
$env:PATH = "$msvc\bin\Hostx64\x64;$env:PATH"
$env:LIB  = "$msvc\lib\x64;$sdk\ucrt\x64;$sdk\um\x64"
cargo build --release --target x86_64-pc-windows-msvc
```

验证：`objdump -p target\x86_64-pc-windows-msvc\release\moapstool.exe | findstr "DLL Name"`
只应出现 `kernel32`、`ntdll`、`winusb`、`setupapi` 等系统 DLL，不应出现
`vcruntime` 或 `msvcp`。

### Linux 静态构建（musl）

在 Windows 上交叉构建时，使用 Rust 自带的 `rust-lld`：

```bash
LLD="$HOME/.rustup/toolchains/stable-x86_64-pc-windows-gnu/lib/rustlib/x86_64-pc-windows-gnu/bin/rust-lld.exe"
RUSTFLAGS="-C linker=$LLD -C linker-flavor=ld.lld" \
  cargo build --release --target x86_64-unknown-linux-musl
```

验证：

```bash
file target/x86_64-unknown-linux-musl/release/moapstool
# static-pie linked
readelf -d target/x86_64-unknown-linux-musl/release/moapstool | grep NEEDED
# 不应输出任何内容
```

### macOS

无法从 Windows 交叉构建；请在 macOS 上或 CI 中构建。macOS 不支持静态链接
`libc`/`libSystem`，因此只能做到“不携带第三方动态库”，无法做到完全静态 Mach-O。

---

## 设备准备

### Windows

1. 用 [Zadig](https://zadig.akeo.ie/) 为手机的 VID/PID 绑定 **WinUSB** 驱动。
2. `nusb` 直接与 WinUSB 通信，无需安装 libusb DLL。
3. 绑定前设备可能显示为 `CM_PROB_FAILED_INSTALL`，绑定后即可枚举。

### Linux

- 内核驱动不能占用目标接口；必要时卸载 `usbhid`/`cdc_acm` 或使用 udev 规则授予 `usbfs` 权限。
- 如果 `claim interface` 失败，先确认没有其他进程占用设备。

### macOS

- 无需安装驱动；终端需要获得 USB 访问权限。
- 夏普命令默认走串口（`/dev/cu.*`）；也可以用 `--serial-port` 显式指定。

---

## 快速开始

```bash
# 查看帮助
moapstool --help
moapstool fujitsu --help
moapstool sharp --help

# 富士通 F-01C（G4）
moapstool fujitsu maker --protocol G4 --vid 0x04C5 --pid 0x11E8 --port 0
moapstool fujitsu version --protocol G4 --vid 0x04C5 --pid 0x11E8
moapstool fujitsu nv read 1 18 17 0 1 --protocol G4 --vid 0x04C5 --pid 0x11E8
moapstool fujitsu nv dump --table-address 0x60A67748 --table-count 1140 \
  --output dumps/f01c-nv --protocol G4 --vid 0x04C5 --pid 0x11E8
moapstool fujitsu finish --protocol G4 --vid 0x04C5 --pid 0x11E8

# 夏普（G5）
moapstool sharp maker --protocol G5 --vid 0x04DD --pid 0x1234
moapstool sharp version --protocol G5 --vid 0x04DD --pid 0x1234
moapstool sharp nv read 1 2 3 0 1 --protocol G5 --vid 0x04DD --pid 0x1234
moapstool sharp finish --protocol G5 --vid 0x04DD --pid 0x1234

# 夏普 G4
moapstool sharp maker --protocol G4 --vid 0x04DD --pid 0x1234
moapstool sharp nv read 1 2 3 0 1 --protocol G4 --vid 0x04DD --pid 0x1234
```

### PDTF 备份与还原

```bash
# 列出机型
moapstool sharp pdtf devices --vid 0x04DD --pid 0x1234

# 备份
moapstool sharp pdtf backup --protocol G5 --device SH07F \
  --vid 0x04DD --pid 0x1234 --output backups/phone

# 离线检查 / 解包 / 重建
moapstool sharp pdtf inspect backups/phone --device SH07F
moapstool sharp pdtf unpack backups/phone.capture --device SH07F --output backups/unpacked
moapstool sharp pdtf build backups/phone --device SH07F --output backups/phone-edited

# 生成还原计划并写入
moapstool sharp pdtf prepare-restore backups/phone-edited --device SH07F --output plans/phone
moapstool sharp pdtf restore plans/phone --protocol G5 --device SH07F \
  --vid 0x04DD --pid 0x1234 --yes --output sessions/restore
moapstool sharp pdtf finish --protocol G5 --vid 0x04DD --pid 0x1234
```

### 离线 CP 编解码

```bash
moapstool sharp pdtf cpsencode plain.bin --device SH07F --id KEITAIWORLD --output data.cp
moapstool sharp pdtf cpsdecode data.cp --device SH07F --id KEITAIWORLD --output decoded.bin
```

`--device`/`--model` 大小写敏感，会原样参与 KDF；编码与解码必须使用同一个机型与 ID。

---

## 命令参考

### 富士通

| 命令 | 说明 |
|---|---|
| `fujitsu maker` | 进入 Maker 模式（G1–G5） |
| `fujitsu finish` | 发送 END 并验证重启 |
| `fujitsu version` | 读取版本块 |
| `fujitsu raw` | 发送原始 HEX |
| `fujitsu nv read/write/dump/memread/memdump/memwrite` | NV 与内存访问 |
| `fujitsu dbgflg read/on/off/restore` | 调试标记与 NOR 备份/还原 |
| `fujitsu fs listpartition/checkdavailable/listdir/listfile/pull/push/mkdir/delete/setreadonly/systemdump` | 文件系统 |
| `fujitsu pdtf ...` | Symbian PDTF |

### 夏普

| 命令 | 说明 |
|---|---|
| `sharp maker` | 进入 Maker 模式（G4/G5） |
| `sharp fjmaker` | 切换到 Fujitsu Maker（仅 G5） |
| `sharp shedl` | 进入 SHEDL 下载模式 |
| `sharp finish` | 发送 END 并验证重启（USB/串口） |
| `sharp version` / `sharp raw` | 版本与原始报文 |
| `sharp nv read/write/dump/memread/memdump` | NV 与内存访问（G4/G5） |
| `sharp dbgflg read/on/off` | 调试标记 |
| `sharp prdflag read/on/off` | 生产标记（G4/G5） |
| `sharp fs ls/copy/delete/tree` | F950 文件操作（G4 仅 `ls`） |
| `sharp pdtf ...` | Symbian PDTF |

---

## 重要约定

- **协议必须显式指定**：夏普设备命令需要 `--protocol G4|G5`；富士通命令需要
  `--protocol G1|G2|G3|G4|G5`。不再依赖默认值。
- **`--device` / `--model` 大小写敏感**：`SH07F` 与 `sh07f` 会被 KDF 视为不同机型。
- **非交互确认**：所有改机操作统一要求 `--yes`，包括 Fujitsu 文件系统的
  `push`/`mkdir`/`delete`/`setreadonly`。缺少 `--yes` 时在打开 USB 之前返回用法错误
  （退出码 2）。这一点有意偏离 Python 原版，以安全一致性优先。
- **`-savelog` / `--savelog`**：可出现在命令行任意位置，写入 UTF-8 诊断日志。
- **退出码**：`0` 成功；`1` 运行时失败；`2` 用法/参数错误；`130` Ctrl-C。
- **受保护内存窗口**：`0x61E80000..0x61F00000` 拒绝读写。
- **finish 的 END/RESET 没有 USB 应答是正常的**：手机会立即重启，不要等待回包。

### SH-G4 说明

- Maker 入口使用 `C1 01 01`（mode `1`）。
- NV/内存命令走 CCPU：G5 的 `E4/E0/40` 信封会在 G4 客户端内被剥掉，只发送
  `C4 02/04/05` 命令字节。
- PDTF 切换使用 selector `0x81`，并等待 preparation 应答后再切换。
- SH-08C 可能用 `C6 81` + `ERR`/`NG` 表示 PDTF 应用未就绪，客户端会直接报错。

---

## 产物与磁盘格式

- NV 整表导出：`AA_GG_II.bin` + `manifest.json`（含 key/size/SHA-256），支持 `--resume`。
- `systemdump`：`.systemdump/{manifest.json, files.index, partial/...}`，以 URL 百分号编码的 TSV 记录续传。
- PDTF：`*.capture` → `files/<drive>/...` + `backup.json`；还原计划为 `restore-stream.bin` + `restore.json`。
- CP：176 字节大端头 + MISTY1-CBC 密文，编码随机化，解码校验收缩键哈希与填充。

这些格式与 Python 原版保持兼容，可直接复用已有的备份与导出产物。

---

## 故障排查

| 现象 | 处理 |
|---|---|
| Windows 上 `claim interface` 失败 | 确认已用 Zadig 绑定 WinUSB，且没有其他程序占用设备 |
| Linux 上接口被占用 | 卸载 `usbhid`/`cdc_acm`，或配置 udev 权限 |
| `PyUSB backend unavailable`（原版） | 本 Rust 版不需要 libusb；请使用当前二进制 |
| `finish` 只有 TX、没有 RX | 正常行为，手机会立即重启 |
| G4 Maker 重启后 mode 01 激活失败 | 干净重启手机后重试；这是启动期状态不一致，不是协议错误 |
| F-02D 出现 `Maker CDC setup failed: endpoint stalled` | G5 会记录警告并继续；若 version/NV 可读，Maker 会话正常 |
| 缺少 `--yes` | 退出码 2；改机操作必须显式确认 |
| CP 解码报 “key hash mismatch” | `--device`/`--model` 或 `--id` 与编码时不一致 |

---

## 开发

```bash
cargo test            # 协议编解码、CP、PDTF、NV 等单元测试
cargo fmt --check     # 格式检查
cargo clippy          # 静态检查
```

协议层与命令层分离：

```text
src/protocol/mcpc.rs          MCPC 分帧/转义
src/protocol/makercmd/        富士通 MakerCmd / NV / FS
src/protocol/shtestmode/      夏普 SHTESTMODE、G4、串口、PDTF 编解码
src/protocol/pdtf/            PDTF 会话编排
src/crypto/                   MISTY1 与 Symbian CP
src/command/                  各 vendor 的命令实现
src/cli/                      clap 树、输出、--yes 策略
```

---

## 许可证

GPL-3.0-or-later，与上游 Python 项目一致。详见 [LICENSE](LICENSE)。
