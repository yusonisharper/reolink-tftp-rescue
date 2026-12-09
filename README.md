# reolink-tftp-rescue

Hikvision-style TFTP unbrick for Reolink cameras with a Novatek SoC.

`reolink_rescue_inject.py` adds a small rescue hook to the U-Boot inside an original Reolink firmware.
Install the patched firmware once, the normal way (app, web UI or client). From then on the camera
checks for a TFTP server every time it boots, and can be reflashed with any original Reolink firmware,
even when Linux no longer starts. You need no UART, no flash programmer and no opened case.

```
python reolink_rescue_inject.py  IPC_xxx.pak            # -> IPC_xxx.TFTP-rescue.pak, install it once
python tftp_rescue_server.py     IPC_xxx.pak            # when the camera is bricked: serve a firmware...
                                                        # ...and power-cycle the camera
```

> **Status: experimental.** The ARM32 version of this approach has been used on real cameras
> (B800, Duo 2V). The generic injector in this repository has been tested in an emulator on 14
> firmwares, but not yet on hardware. It has never run on an AArch64 camera or an eMMC camera.
> Flashing a broken U-Boot hard-bricks a camera. Use this only if you can recover with UART or a
> flash programmer, and at your own risk.

## How it works

On every boot, before the normal boot command (`nvt_boot`) runs, the rescue code:

1. asks `192.168.1.11` for `firmware.pak` over TFTP, using U-Boot's own default network settings
   (camera `192.168.1.99`). If no server answers, the camera boots normally about 3 seconds later.
2. checks the received package: CRC, board (PAKS board name or PAK board-family type), flash
   layout (every image must have this camera's flash offset and partition size), SoC in the device
   tree, kernel format.
3. writes kernel, rootfs, app / ai and fdt, reads each one back and compares it. A failed write is
   retried up to three times. Images that are already on the flash are not written again: NOR
   (`sf update`) skips unchanged sectors; on NAND and eMMC a non-UBI image (kernel, fdt, ai, raw
   squashfs) is read back first and skipped if identical. UBI images are always rewritten, because UBI
   changes its partition at run time and the uncompared rest of the partition may be what is broken.
4. boots the new firmware.

loader, uboot, atf and the settings partitions (para, ...) are never written, so the rescue stays in
place after every recovery. After the package arrives, the camera reports its progress as TFTP
read requests (`rescue-got-v6-...`, `rescue-write-kernel-...`, `rescue-done-ok-...`).
`tftp_rescue_server.py` prints these, so you can follow the recovery without UART.

Any TFTP server works if the file is renamed to `firmware.pak`. The bundled server saves the rename,
shows the status reports, and on Windows adds `192.168.1.11` to the network adapter temporarily.

## Requirements

- Python 3.8 or newer. Both scripts use only the standard library.
- A PC on the same Ethernet segment as the camera. A direct cable or a switch works. With a PoE
  camera, use a PoE switch or injector.
- To rebuild the rescue code (not needed to use it): `arm-linux-gnueabihf-gcc` and
  `aarch64-linux-gnu-gcc`, for example in WSL or Linux.
- To run the tests: `pip install unicorn`.

## 1. Make the rescue firmware

```
python reolink_rescue_inject.py <firmware.pak | firmware.paks | download.zip> [-o output]
```

Start from an original firmware for your exact model. A Reolink download `.zip` is accepted as it
is. The script prints what it found and writes `<name>.TFTP-rescue.pak/.paks`. If it cannot handle
the firmware safely, it prints `REFUSED: <reason>` and writes nothing.

| option | |
|---|---|
| `--cam-ip`, `--server-ip` | other addresses for the rescue (default: U-Boot's `192.168.1.99` / `192.168.1.11`) |
| `--file` | file name the camera asks for (default `firmware.pak`) |
| `--fwver`, `--keep-fwver`, `--uboot-ver` | PAKS only: version strings (e.g. `--fwver v3.0.0.4315_2612090000`), see below |
| `--json out.json` | write all analysis results and addresses to a file |

Install the result once, like a normal firmware update.

- Classic `.pak`: the camera's updater writes every section, U-Boot included.
- `.paks`: the updater skips any section whose version equals the installed one, and refuses a
  package whose version equals the installed one (the Reolink client reports "identical with the
  current version"). The injector therefore raises the uboot section version by 1, and changes the
  firmware version `v3.0.0.<build>_<YYMMDDHHMM>` to `<build + 1>_<now>`, in the package header and in
  the app section. The camera still reports the version stored inside its app partition afterwards.

A later firmware update that carries its own uboot section replaces the rescue U-Boot. Inject that
firmware too if you want to keep the rescue.

## 2. Recover a camera

1. Connect the PC to the camera's network.
2. Run `python tftp_rescue_server.py <original firmware for this camera>`.
   - **Windows**: the script asks for administrator rights. It then adds `192.168.1.11/24` to the
     adapter that has the default route (`--iface "<name>"` picks another adapter), adds a temporary
     firewall rule, and removes both when it exits.
   - **Linux / macOS**: add the address yourself and run as root, because TFTP uses port 69:
     `sudo ip addr add 192.168.1.11/24 dev eth0` (macOS: `sudo ifconfig en0 alias 192.168.1.11/24`),
     then `sudo python3 tftp_rescue_server.py firmware.pak`.
3. Power-cycle the camera. The transfer starts within a few seconds. Writing takes about 1–2 minutes
   on NOR flash and several minutes on NAND or eMMC. Do not cut power until the server prints
   `rescue-done-ok`. The camera then boots the new firmware by itself.

Server options: `--keep` keeps serving after a result, `--no-ip` / `--ip` set the listen address,
and `--version` prints the version.

### Status reports

| report | meaning |
|---|---|
| `got-v6-<size>-<addr>` | file received; `v6` is the camera's rescue version |
| `checked-<n>` | package accepted, n images will be written |
| `write-<part>-<len>-<try>` | writing a partition |
| `same-<part>-<len>` | image already on flash, not written again |
| `done-ok` | everything written and verified, the camera boots |
| `done-FAILED` | a partition could not be written after 3 tries; power-cycle and try again |
| `err-crc`, `err-crc-img` | data damaged (download or file) |
| `err-board`, `err-layout`, `err-fdt-board`, `err-kernel-magic` | firmware for another camera: nothing written |
| `err-download` | file larger than the camera's RAM buffer: download stopped, nothing written |
| `err-write`, `err-read`, `err-verify` | flash problem on one try (retried) |
| `info-nolimit` | the rescue could not cap the TFTP download size in U-Boot (harmless with a correct file) |

## What the injector supports

All of the following is detected automatically from the firmware; there are no per-model tables.

| | |
|---|---|
| package formats | classic PAK (32- and 64-bit fields), PAKS / "SKAP" (32- and 64-bit fields), `.zip` downloads |
| U-Boot containers | plain Novatek image; BCL1 (LZ77) compressed image, stored uncompressed afterwards and only when the loader is shown to accept that; eMMC boot image of the NT17EM boards (block checksums rebuilt) |
| U-Boot | Novatek U-Boot 2019.04 ARM32 (NA51055, NA51089) and 2021.10 AArch64 (NS02302 family) |
| flash | SPI NOR (`sf`), SPI NAND (`nand`), eMMC (`mmc`, device index from the device tree) |

How the pieces are found:

- **Hook**: the command named in the default `bootcmd` (`nvt_boot`), its `cmd_tbl` entry and its
  dynamic relocation entry. The relocation is turned into NONE, and the function pointer points at
  the rescue code. That code is appended to the image and runs from the original load area, which
  U-Boot no longer uses after it relocates itself.
- **U-Boot functions** (`run_command`, `printf`, `env_get`): found by how they are used (format
  strings, environment variable names, the `GD_FLG_ENV_READY` test, the hush `run_command` wrapper),
  not by fixed addresses.
- **Memory**: from the device tree's `/nvt_memory_cfg` (`linuxtmp` for the TFTP and read-back
  buffers, the U-Boot region), `/memreserve/`, `/reserved-memory` (only on U-Boots whose lmb honours
  it), and U-Boot's own heap size. The rescue code never lies where U-Boot relocates to.
  - Oversized downloads: while downloading, the rescue shrinks U-Boot's DRAM bank (`bd->bi_dram`) to
    the end of its buffer, so U-Boot stops an oversized file instead of overwriting itself.
- **Flash**: the device tree node whose `partition_*` children match the package gives the flash
  type, the partition table and the eMMC device.

Tested firmwares (emulator; see Tests):

| model | board | SoC / U-Boot | flash | package |
|---|---|---|---|---|
| B800 | IPC_5158M8M_V2 | NA51089, ARM32 | NOR | PAK |
| D1200, B1200 | IPC_52316M12MP | NA51055, ARM32, BCL1 | NOR | PAK |
| E1 Pro | IPC_566SD54MP | NA51089, ARM32 | NOR | PAK |
| CX410, CX410W | IPC_NT1NA44MP | NA51089, ARM32 | NAND | PAK |
| RLC-1212A, RLC-1224A | IPC_523B18128M12MP / IPC_523D8128M12MP | NA51055, ARM32 | NAND | PAK |
| Video Doorbell WiFi | DB_566128M5MP_W | NA51089, ARM32, BCL1 | NAND | PAK |
| RLC-810A | IPC_56064M8MP | NA51089, ARM32, BCL1 | NAND | PAKS |
| Duo 2V PoE | IPC_NT7NA58MP | NA51055, ARM32 | NAND | PAKS |
| Elite WiFi | IPC_NT15NA58MPW | NS02302, AArch64 | NAND | PAK (64-bit) |
| OMVI 3i WiFi | IPC_NT17NA510MPW | NS02302, AArch64 | NAND | PAKS |
| RP-PCB8MX | IPC_NT17EM118MPB60B | NS02302, AArch64 | eMMC | PAKS (64-bit) |

Models that are the same hardware in another housing accept each other's firmware, because nothing
in the package can tell them apart. Examples: B800 / D800, RLC-1212A / RLC-1224A, D1200 / B1200,
CX410 / CX410W.

The injector refuses, with a reason:

- packages without a uboot section, or with a damaged CRC
- non-Novatek U-Boots
- U-Boots that already contain a rescue hook
- a uboot partition too small for the hook
- firmware larger than the camera's free RAM
- a partition layout that disagrees between package and device tree

## Files

| file | |
|---|---|
| `reolink_rescue_inject.py` | the injector; the compiled rescue code for both architectures is embedded |
| `reopkg.py`, `ubootan.py`, `nvtfdt.py` | package formats, U-Boot analysis, device tree reader (used by the injector) |
| `tftp_rescue_server.py` | TFTP server with status display (standalone) |
| `rescue_generic.c`, `rescue_generic.ld` | the rescue code (one source for ARM32 and AArch64, all settings come from a config block filled in by the injector) |
| `build_generic.sh`, `mkreloc.py`, `embed_blobs.py` | rebuild the rescue code and embed it into the injector |
| `emu_generic.py`, `run_tests.py` | emulator tests |

### Rebuilding the rescue code

```
bash build_generic.sh
```

Each architecture is linked at two base addresses. Every word that differs by exactly the base delta
becomes a relocation for the injector; anything else fails the build. The ARM32 code uses only
literal pools (`-mword-relocations`). The AArch64 code uses `-mcmodel=tiny` and is fully
position-independent. The result is embedded into `reolink_rescue_inject.py`.

## Tests

```
pip install unicorn
python run_tests.py <folder with original firmwares> <output folder>
python emu_generic.py <injected package> <original package> [foreign packages...]
```

`run_tests.py` injects every firmware in the folder. It then runs the rescue code of each result in
Unicorn, with U-Boot's functions replaced by models of the real ones:

- the gd register
- the `bd_t` DRAM bank and how tftpboot uses it as its size limit (lmb)
- ARM32 alignment faults (U-Boot runs with SCTLR.A set)
- cache-line aligned DMA sources
- NAND writes only to erased pages
- flash writes only inside the rescue partitions
- rescue-code writes only to its own buffers

Scenarios:

- no server
- reduced and full original package, and the injected package itself
- one damaged byte, a truncated file, a non-firmware file, firmware for other platforms
- an oversized file
- a flash write error and a read-back mismatch, each followed by a retry
- a `bd_t` layout where the DRAM bank is not found
- the same package twice (non-UBI images skipped the second time, UBI images rewritten)

## License

MIT, see [LICENSE](LICENSE).

## Disclaimer

Not affiliated with or endorsed by Reolink. "Reolink" is a trademark of its owner. This project
modifies the boot loader of your device. A mistake can make the camera unbootable without hardware
tools. It is provided as is, without warranty of any kind.
