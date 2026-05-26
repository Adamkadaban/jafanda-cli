# localKey Extraction

Tuya LAN access requires a device-specific `localKey`. This key is needed before `jafanda status` or `jafanda air` can read local telemetry.

## Important Constraints

- A `localKey` is per device, not per model or vendor.
- Encrypted Tuya LAN captures do not reveal the `localKey`.
- A key can rotate when the device is removed, re-added, factory reset, re-paired, or transferred.
- Store the key only in ignored local state such as `.jafanda/` or in a password manager.

## Recommended Paths

1. **Tuya IoT Cloud account linking.** Use Tuya's documented developer workflow or TinyTuya's setup wizard to link the app account that owns the device and retrieve device metadata.
2. **Authenticated app metadata.** Thing/Tuya SDK apps commonly load device beans containing `devId`, `productId`, protocol version, DPS schema, and `localKey` after login.
3. **Authorized dynamic analysis.** If you own the device/account, use Frida against your own app session to observe SDK localKey getters and setters. The script in `scripts/frida/tuya-localkey-generic-hook.js` hooks common `com.thingclips.*` and `com.tuya.*` SDK classes.
4. **Vendor logs.** Some app builds may log local-network keys during debugging. This is opportunistic and should not be treated as a universal Tuya behavior.

## Frida Hook Workflow

Use this only on apps, accounts, and devices you are authorized to test.

```sh
PID=$(adb -s DEVICE shell pidof com.example.app | tr -d '\r')
frida -D DEVICE \
  -p "$PID" \
  --realm=native \
  --runtime=qjs \
  -l scripts/frida/tuya-localkey-generic-hook.js \
  -q -t 40
```

After the hook is installed, log in, open the device list, open the target device panel, refresh or toggle a safe control, and watch for `localKey` events. Validate any candidate before trusting it.

## Validation

```sh
uv run jafanda key import --device YOUR_DEVICE_ID --ip 192.0.2.10 --protocol-version 3.4
uv run jafanda key validate --device YOUR_DEVICE_ID
```

If validation fails, check:

- Device IP and LAN reachability.
- Protocol version (`3.3`, `3.4`, or `3.5`).
- Whether the device was re-paired and rotated its key.
- Whether the candidate came from the same device ID you are probing.

## TinyTuya Equivalent

```python
import tinytuya

device = tinytuya.Device("YOUR_DEVICE_ID", "192.0.2.10", "<local-key>")
device.set_version(3.4)
device.set_socketTimeout(8)
device.set_socketPersistent(True)
print(device.status())
```

## Safety

Do not publish raw localKeys, Tuya account tokens, MQTT credentials, packet captures containing private traffic, proprietary APKs, or decoded vendor source.
