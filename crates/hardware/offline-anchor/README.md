<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# DSM Offline Anchor Appliance: Assembly Blueprint

**Rev E · pocket case · Raspberry Pi Pico 2 W + MIKROE Secure Tropic Click (TROPIC01)**

This guide covers building the hardware anchor that DSM uses for offline bearer transfer. The appliance has two parts: an RP2350 microcontroller (on a Raspberry Pi Pico 2 W) and a TROPIC01 secure element (on a MIKROE Secure Tropic Click). They are joined by six wires and fit together in a 3D-printed case about the size of a key fob. The appliance plugs into a phone over USB-OTG.

The appliance proves **device identity only**. Transfer uniqueness is a software property of the DSM state machine, and the firmware is not the transfer authority. See `crates/dsm-anchor-core` (the appliance and the anchor's states) for the authority model, and [`docs/bench-proofs/`](../../../docs/bench-proofs/) for the July 2026 counter log, made on an earlier design in which the receiver read the chip's counter; today's on-silicon record is the secure-boot RUNBOOK's "What has run on silicon".

| Sheet | Contents |
|---|---|
| [Sheet 1: Wiring & pinout](sheet-1-wiring.svg) | Both boards' pinouts, the six-wire harness, net list, SPI bus parameters, and wire-entry detail |
| [Sheet 2: Enclosure & stack-up](sheet-2-enclosure.svg) | Dimensioned base and lid traced from the STLs, the stack-up section, BOM, print settings, and assembly sequence |
| [blueprint.pdf](blueprint.pdf) | Both sheets in one file, for printing |

![Sheet 1: wiring & pinout](sheet-1-wiring.svg)

![Sheet 2: enclosure & stack-up](sheet-2-enclosure.svg)

---

## 1. Bill of materials

| # | Qty | Part | Notes |
|---|---|---|---|
| 1 | 1 | **Raspberry Pi Pico 2 W** (RP2350) | Get it **without headers**. Its RP2350's stepping is marked on the package, and the try-run's first line says it. A note, not a requirement (owner, 2026-11-06): on A2 and A3 a physical glitch at boot can run unsigned code (errata RP2350-E24, and on A2 also E16, E20, E21), which A4 fixes. This is the board the firmware is tested on. A non-W Pico 2 has the same pinout but is untested. |
| 2 | 1 | **MIKROE-6559 Secure Tropic Click** (TROPIC01) | Use the whole board and **do not snap off** the Click Snap module. Don't fit headers. Which TROPIC01 part it carries is not on its label, and it matters: the firmware reads it and refuses a part it cannot trust (`crates/dsm-anchor-secure-monitor/scripts/anchor-secure-boot/RUNBOOK.md`). |
| 3 | 6 | Wire, 28–30 AWG stranded silicone | Cut 60–80 mm per lead. Six colours make checking easier. |
| 4 | 4 | Screw, M2 × 5 mm, self-tapping | Fixes the Pico to the standoffs (Ø1.7 pilots). |
| 5 | 2 | Screw, M2 × 6 mm, countersunk self-tapping | Fixes the lid to the base. |
| 6 | 1 | `3d-print-enclosure/base.stl` | PETG preferred, PLA works. |
| 7 | 1 | `3d-print-enclosure/lid.stl` | PETG preferred, PLA works. |
| 8 | 1 | USB cable, micro-USB to phone (OTG) or computer | |

**Tools:** a fine-tip soldering iron, flux, flush cutters, a small Phillips driver, a multimeter, and a 3D printer.

Datasheets: [Secure Tropic Click (MIKROE-6559)](https://www.mouser.com/datasheet/2/272/Secure_Tropic_Click-3574756.pdf) · [TROPIC01](https://download.mikroe.com/documents/datasheets/TROPIC01_datasheet.pdf)

## 2. Wiring

The firmware fixes the pin map (`crates/dsm-anchor-secure-monitor/src/anchor_glue.rs`). The wiring below, on the Pico's right side, is the one every image is built for by default.

| Wire | Signal | Pico 2 W | Pico pin | Click pad (left header) | Direction | Suggested colour |
|---|---|---|---|---|---|---|
| W1 | SPI SCK | GP18 | 24 | SCK | Pico → SE | yellow |
| W2 | SPI MOSI | GP19 | 25 | **SDI** | Pico → SE | green |
| W3 | SPI MISO | GP16 | 21 | **SDO** | SE → Pico | white |
| W4 | Chip select | GP17 | 22 | CS | Pico → SE | orange |
| W5 | +3.3 V | 3V3(OUT) | 36 | 3V3 | supply | red |
| W6 | Ground | GND | 23 (or 38) | GND | return | black |

**Bus:** RP2350 SPI0, mode 0 (CPOL 0, CPHA 0), 1 MHz, 8-bit frames. CS is an ordinary push-pull GPIO that the firmware drives.

**The left side instead.** A board wired on the Pico's left side uses SPI1, and its images are built with the `chip_on_spi1` feature (for example `--features bench_self_enroll,chip_on_spi1`). Nothing else changes, and the bus stays Secure either way. The pins are fixed by the RP2350's SPI1, so the signals cannot be mirrored straight across from the right side:

| Signal | Pico 2 W | Pico pin | Click pad |
|---|---|---|---|
| SPI MISO | GP12 | 16 | **SDO** |
| Chip select | GP13 | 17 | CS |
| Ground | GND | 18 | GND |
| SPI SCK | GP14 | 19 | SCK |
| SPI MOSI | GP15 | 20 | **SDI** |
| +3.3 V | 3V3(OUT) | 36 | 3V3 |

A board wired this way runs no image built without the feature: the default images drive the right side, and its chip never answers (every warm-up status reads `ff`).

> [!WARNING]
> **3.3 V only.** The TROPIC01 runs from the Pico's 3V3(OUT), pin 36. Never connect VBUS or VSYS (5 V) to the Click.

> [!NOTE]
> MOSI goes to **SDI** and MISO comes from **SDO**: the Click labels its pads from the chip's point of view. Swapping these two wires is the most common wiring mistake.

Leave GPO, every NC pad, and both rows of Click Snap pads unconnected. The MIKROE datasheet says the shipped TROPIC01 firmware doesn't support GPO.

## 3. Print the enclosure

Print `3d-print-enclosure/base.stl` and `3d-print-enclosure/lid.stl` with 0.2 mm layers, 3 perimeters, 25 % infill, **no supports** and no brim. Both parts are already oriented flat face down. The base takes about 2 h and the lid about 1 h, using roughly 35 g of filament in total. See [`3d-print-enclosure/PRINT-NOTES.txt`](3d-print-enclosure/PRINT-NOTES.txt).

Key dimensions, measured from the STLs (Sheet 2 has the full drawing):

| Feature | Value |
|---|---|
| Body (without lanyard tab) | 31.3 × 56.1 mm |
| Overall with tab | 33.6 × 60.45 mm |
| Assembled height | 15.8 mm |
| Cavity | 27.7 × 52.5 mm, floor 1.6 mm |
| Pico standoffs | 11.4 × 47.0 mm pattern, seat at z = 8.0, Ø1.7 pilots |
| Lid screws | M2 pilots Ø1.7 in the side-wall bosses, 25.8 mm apart |
| Click seat (ribs + far-end lip) | z = 3.5 |
| USB opening | 9.6 mm wide, sill at z = 8.8 |
| Lid | 2.0 mm plate, Ø1.8 BOOTSEL pinhole, 2.4 × 5.0 LED slot, 2 clamp tabs reaching to z = 5.45 |

## 4. Assemble

Inside the case the Click lies **under** the Pico. Sheet 1 draws the two boards side by side only to make the wiring readable.

1. **Test-fit.** Set the bare Pico, component side up, on the four standoffs with its USB connector in the opening. Then take it out again.
2. **Wire the Click.** Push each of the six leads through its plated hole **from the component side**. Solder them on the underside and trim the joints to **≤ 1 mm**, because the Click rests on 3.5 mm ledges only 1.9 mm above the floor (Sheet 1, Detail A).
3. **Seat the Click.** Lay it component side up on the side ribs, with the **TROPIC01 (Snap) end toward the USB end** and the far end tucked under the retaining lip. In this orientation the header joints clear the side ribs.
4. **Wire the Pico.** Bring the leads up and push them into the Pico **from the underside**: pins 21, 22, 23, 24, 25 and 36. Solder them on top and trim flush. Keep the wires along the side walls and away from the USB connector and BOOTSEL button.
5. **Check before power.** With a multimeter, confirm that each lead runs from its Pico pin to its Click pad as in the table above. Confirm there is **no short between 3V3 and GND**, and that there is no continuity between neighbouring SPI lines.
6. **Screw down the Pico** with 4 × M2 × 5 mm screws. Don't overtighten into PETG.
7. **Flash and self-test before closing** (section 5).
8. **Close the lid.** The two tabs at the USB end clamp the Click's edges. Fix the lid with 2 × M2 × 6 mm countersunk screws. The BOOTSEL button stays reachable through the pinhole with a paperclip, and the LED shows through the slot.

## 5. Firmware bring-up and self-test

The firmware is two TrustZone images: the Secure monitor ([`crates/dsm-anchor-secure-monitor`](../../../crates/dsm-anchor-secure-monitor)), which holds the TROPIC01 session, the anchor and its R-memory record, and the Non-secure USB transport ([`crates/dsm-anchor-nonsecure-app`](../../../crates/dsm-anchor-nonsecure-app)), which the monitor's build embeds. Both are excluded from the host workspace (they build for thumbv8m only). Building them needs the `thumbv8m.main-none-eabihf` Rust target, `clang`, and `arm-none-eabi-ar` and `arm-none-eabi-objcopy` (`crates/dsm-anchor-secure-monitor/.cargo/config.toml`); loading them needs `picotool`. The bench tool, [`crates/dsm-anchor-bench`](../../../crates/dsm-anchor-bench), runs on the host and on Linux needs `libudev-dev`. In short:

```sh
# The trial image: no OTP burned, no pairing key or access rule written; its install is a trial, cleared at the next boot.
cd crates/dsm-anchor-secure-monitor
cargo build --release --features bench_self_enroll   # thumbv8m.main-none-eabihf; embeds the Non-secure image

# Hold BOOTSEL (paperclip through the lid pinhole once closed) while plugging in USB, then:
picotool load -v -x -t elf target/thumbv8m.main-none-eabihf/release/dsm-anchor-secure-monitor

# Then, once it re-enumerates:
cd ../dsm-anchor-bench && cargo build --release
./target/release/used-chip-bench --port <serial> --check
./target/release/used-chip-bench --port <serial> --try-run
```

**Every board goes through the try-run before anything is burned on it.** The trial image goes through an install on this board and this chip with the permanent parts substituted, reports each step and how long it took, and says what an install would make permanent. Do not go on unless every step says `ok`.

A production image does nothing to its chip until the board's sealed secret is in OTP (the secure-boot runbook below), and says so over USB. A started appliance stays unprovisioned, and connecting it to a phone changes nothing: the DSM app offers its try-run, shows what an install makes permanent, and installs only when told to.

**A board pays or is paid offline only under the owner's stamp** (DSM Amendment A38). The wallet installs for good only a stamped board, and receivers refuse an unstamped one; a board assembled from this guide can run the trial image and its try-run, and nothing more, until the owner has set it up and stamped it (the RUNBOOK's Step 9d).

When it's working, the appliance enumerates over USB-CDC as **"DSM Anchor"** (VID `0x1209`, PID `0xD5A1`). The DSM Android app finds it by that ID (`dsm_client/android/app/src/main/java/com/dsm/wallet/bridge/LocalPicoUsb.kt`), and its debug build's USB filter (`dsm_client/android/app/src/debug/res/xml/pico_device_filter.xml`) matches it when the appliance is plugged into a phone over USB-OTG.

> [!CAUTION]
> **Assembly, the self-test and the try-run change nothing permanent. The two steps below do,** and neither is part of building the appliance. Read each one in full, and go through the try-run on this board first.
> - [`crates/dsm-anchor-secure-monitor/scripts/anchor-secure-boot/RUNBOOK.md`](../../../crates/dsm-anchor-secure-monitor/scripts/anchor-secure-boot/RUNBOOK.md) burns RP2350 secure-boot and sealed-secret OTP fuses. A wrong value bricks the board.
> - Installing from the DSM app closes the TROPIC01 to a second birth: it writes the board's own pairing key, invalidates the factory key and revokes the commands a second birth would use. It cannot be undone, and the chip then serves only that owner's device. A wallet wiped or created anew cannot use it, so install only from a wallet you will keep.

## 6. Troubleshooting

| Symptom | Likely cause |
|---|---|
| No USB device appears | Firmware not flashed, or the cable is charge-only. Re-enter BOOTSEL and reflash. |
| Click PWR LED is off | W5 (3V3) or W6 (GND) is open. Check pin 36 and pin 23. |
| USB works, but the chip-ID / handshake step fails | SDO and SDI are swapped (W2/W3), CS is on the wrong pin, or a joint is cold. The firmware waits about 1 s after power-up before its first SPI transaction. |
| The Click rocks or won't lie flat | Underside joints are too tall. Trim them to ≤ 1 mm. |
| The lid won't seat | A wire is caught under the lid skirt or over the USB connector. Re-route it along the wall. |

## 7. Enclosure revisions

- **Rev E (current).** The side walls, the two lid-screw bosses and the matching lid countersinks moved out 0.75 mm per side, so the case is 1.5 mm wider. In Rev D the bosses sat too close to the Pico and had to be shaved by hand before the Pico and its USB connector would line up. Nothing on the centre line moved: the Pico standoffs, USB opening, BOOTSEL pinhole, LED slot, Click ribs, retaining lip and lid clamp tabs are where they were. [`src/widen_rev_e.py`](src/widen_rev_e.py) records exactly how Rev E was derived from Rev D.
- **Missing stencil.** `PRINT-NOTES.txt` refers to a `stencil.stl` alignment plate for checking the BOOTSEL and LED positions. That file isn't in this folder yet.

## Files

```
crates/hardware/offline-anchor/
├── README.md               this guide
├── sheet-1-wiring.svg      blueprint sheet 1
├── sheet-2-enclosure.svg   blueprint sheet 2
├── blueprint.pdf           both sheets, printable
├── 3d-print-enclosure/
│   ├── base.stl            case body (Rev E)
│   ├── lid.stl             lid (Rev E)
│   └── PRINT-NOTES.txt     slicer settings
└── src/                    generators for the two sheets
    ├── common.py           (sheet 1 has no dependencies;
    ├── sheet1.py            sheet 2 traces the STLs and needs
    ├── sheet2.py            `pip install trimesh numpy`)
    └── widen_rev_e.py      how Rev E was derived from Rev D
```

To regenerate the drawings after changing the STLs or the pin map, run `python3 src/sheet1.py && python3 src/sheet2.py`.
