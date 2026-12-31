# TopScan USB validation on Arch/CachyOS

Standalone, reversible Linux procedure for the USB-only TopScan dongle (`1a86:55d3`). Keep the dongle physically disconnected from OBD-II. USB-C is the only power source.

The package uses WCH's official `ch343ser_linux` driver at commit `b5515b91110f30b8c1a7423674c2dc88f1069a29`. It does not blacklist `cdc_acm`, install a DKMS package, alter Secure Boot, or change persistent USB configuration.

## Host prerequisites

```sh
./check-host.sh
```

Expected target: x86-64 Linux, a running kernel with matching headers, `gcc`, `make`, `git`, `usbutils`, `util-linux`, and the checked-out TopScan Rust workspace. Install only ordinary build tools through the host's package manager; do not install a kernel driver automatically.

## Build the official driver

```sh
./fetch-wch-driver.sh
./build-wch-driver.sh
```

The scripts pin and verify the WCH repository commit. `build-wch-driver.sh` only compiles the module; it does not load or install it.

## Temporarily bind this device

First unplug/replug the dongle USB-C only, then identify it:

```sh
lsusb -d 1a86:55d3
```

Preview the exact sysfs operations:

```sh
sudo ./bind-wch-device.sh --show
```

Apply the device-specific bind only after reviewing the preview:

```sh
sudo ./bind-wch-device.sh --apply ./vendor/ch343ser_linux/driver/usb_ch343.ko
```

The script adds only `1a86 55d3` to `usb_ch343/new_id`, unbinds the matching interface from `cdc_acm`, and binds that interface to `usb_ch343`. It does not touch other CDC devices.

Verify:

```sh
./verify-binding.sh
```

The result must show the matching interface under `/sys/bus/usb-serial/drivers/usb_ch343`, not `cdc_acm`, and a `/dev/ttyCH343USB*` device.

## Physical validation

Build the existing cross-platform CLI from the repository root:

```sh
cd rust
cargo build --release -p topscan-cli
```

Run the standalone wrapper from this package:

```sh
cd ..
./tools/linux-usb-validation/run-validation.sh /dev/ttyCH343USB0
```

The wrapper performs two bounded, read-only requests using the production frame encoder:

1. PassThruOpen / identification operation `0x00` once.
2. Firmware-version operation `0x0B` once, only after the first request's transport result is recorded.

It configures 4,000,000 baud, 8N1, and RTS/CTS through the WCH-bound tty. It records timestamps, host write results, modem state, application TX/RX bytes, response framing, status, and CRC32C validation in a timestamped directory. A successful write is not treated as MCU reception; the application response and checksum must validate.

No diagnostic channel, vehicle request, firmware update, provisioning change, or persistent USB setting is used.

## Optional USB transfer capture

USB capture is opt-in and requires root. It is not needed for the application-level test:

```sh
sudo ./capture-usbmon.sh --start
# run run-validation.sh in another terminal
sudo ./capture-usbmon.sh --stop
```

The capture script loads `usbmon` temporarily and records only the selected USB bus. It does not detach drivers. If `tshark` is unavailable, the script reports that raw usbmon capture is unavailable instead of installing anything.

Expected WCH setup requests from the official driver are documented in `research/ch343-driver-flow-control-analysis-2026-12-30.md`: CH343 `CMD_C1` line configuration and `CMD_C2` modem control. The capture is evidence of what the host sent; it does not prove the dongle's downstream TX wire is electrically connected.

## Restore the original binding

Always restore before unplugging:

```sh
sudo ./restore-cdc-acm.sh --apply
./verify-binding.sh
```

The restore script unbinds only the matching `usb_ch343` interface, removes the temporary VID/PID alias, and rebinds that interface to `cdc_acm`. It does not blacklist or unload `cdc_acm` globally.

## Interpretation

- WCH-bound + valid response: generic CDC initialization was the likely missing condition.
- WCH-bound + no response, with verified CH343 control transfers: host initialization is not sufficient; investigate dongle TX wiring, downstream UART enable, or firmware response routing.
- No WCH device node: stop; do not transmit. Driver binding failed or the module does not support this kernel.
- Any nonzero application status, malformed frame, or CRC failure is a failed request.
