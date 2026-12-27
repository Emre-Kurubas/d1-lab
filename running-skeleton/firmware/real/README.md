# Published firmware as a test set

The demo sample and the lab firmware hold secrets we planted, so they show whether the tool finds
them. They say little about false alarms in firmware we did not write. This folder checks that on
images that open-source ESP32 projects publish.

```bash
cd running-skeleton/backend          # with the virtual environment active
python ../firmware/real/check.py     # downloads the images once (about 11 MB), then a few seconds
```

`manifest.json` names each image with its URL, its SHA-256 and what a person decided about it:

- `findings`: the real secrets in the image (category and first byte). There are none at the moment.
- `known_misses`: text that is a secret and that the tool does not find, with the reason.

The script exits with 1 when an image gives a finding that is not listed, loses one that is, or finds
a known miss. Then look at the finding and change the rule or the manifest. Run it after every change to
`backend/app/detectors/` and before a new tool version goes into `tools/versions.lock`.

The images stay in `cache/`, which is not in Git: they belong to their projects. The script uses a
temporary data folder, so its runs do not appear in the UI. The projects publish no SBOM, so it does
not check CVE matching.

## What the first run showed (2026-12-27)

| Image | Rule set 0.2 | Rule set 0.3 |
|---|---|---|
| OpenMQTTGateway 1.9.1 (two boards; 0.2 measured on M5Atom Lite) | 6 private keys, all false; the run was *partial* and its text not shown | 0 findings, 10 ignored hits |
| Tasmota32 | not measured | 0 findings, 1 ignored hit (`password=<password>` in a help text) |
| WLED 16.1.0 (ESP32, ESP32-S3) | 0 findings, `wled1234` missed (measured on ESP32) | the same: a known miss |
| ESPHome Web 26.11.1 (ESP32, ESP32-C6) | not measured | 0 findings |

- **The false keys** are the strings `-----BEGIN RSA PRIVATE KEY-----`, `-----BEGIN EC PRIVATE KEY-----` and so
  on. They match those of Mbed TLS's PEM parser, so other images that link it can hold them too. The lab
  firmware does not link Mbed TLS, so it never showed this.
- **`wled1234`** is WLED's public default password. It is a plain string with no name next to it, and no rule
  can tell it from other text. The ELF file of the build, which has the variable names, could.
- One image is not supported: a *factory* image (`esphome-web-esp32.factory.bin`) starts with empty flash,
  not with the application, and is rejected as "not a supported ESP32 image". Use the OTA image.
