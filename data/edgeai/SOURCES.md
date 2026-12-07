# Edge-AI sources (downloaded 2026-12-07; all hashes checked against the vendor-published value)

| dir | file | source URL | size | sha256 | vendor hash check |
|---|---|---|---|---|---|
| esphome-ha-voice-pe | home-assistant-voice-esp32s3.ota.bin | https://firmware.esphome.io/home-assistant-voice-pe/home-assistant-voice/26.9.0/home-assistant-voice-esp32s3.ota.bin | 3250048 | 557651452f49f335bc38e7dbed793547e535ee920b660fcbe860a2e3f1d1a842 | matches manifest.json sha256 |
| esphome-ha-voice-pe | home-assistant-voice-esp32s3.factory.bin | https://firmware.esphome.io/home-assistant-voice-pe/home-assistant-voice/26.9.0/home-assistant-voice-esp32s3.factory.bin | 3315584 | 98b7e304e6e91335384a66eaa73aa2bd2dd43c55460cce8694d40e6a7fb9d9da | matches manifest.json sha256 |
| esphome-ha-voice-pe | manifest.json | https://firmware.esphome.io/home-assistant-voice-pe/home-assistant-voice/manifest.json | 1592 | 58b3373e820c87e2de66d400ee063d29bc8948db979008f7e7ae1bd77bedc340 | - |
| esphome-s3-box-3 | esp32-s3-box-3-esp32s3.ota.bin | https://firmware.esphome.io/wake-word-voice-assistant/esp32-s3-box-3/26.6.1/esp32-s3-box-3-esp32s3.ota.bin | 4775408 | 68b0a9f000b00bf85ebc0fee0b441ac600dd313ff0ea4392aefc603f5408417a | matches manifest.json sha256 |
| esphome-s3-box-3 | manifest.json | https://firmware.esphome.io/wake-word-voice-assistant/esp32-s3-box-3/manifest.json | 4626 | 11c00333a19382eb49e434cd09d3c80bd5f3eb53b109456eb22e521db6292d65 | - |
| rpi-apt | Packages-trixie-arm64.gz | http://archive.raspberrypi.com/debian/dists/trixie/main/binary-arm64/Packages.gz | 510860 | a6a9d5323f3e1dd1263b65383aaf025490ae5be0c5e451f1de15b5fa0180b541 | matches InRelease (unsigned check: GPG signature not verified) |
| rpi-apt | Packages-bookworm-arm64.gz | http://archive.raspberrypi.com/debian/dists/bookworm/main/binary-arm64/Packages.gz | 590418 | 7ff9050496a4b2b4fa42616ad29b5ca6bd847884d0d041f86ff2452b03198478 | - |
| rpi-apt | InRelease-trixie | http://archive.raspberrypi.com/debian/dists/trixie/InRelease | 54901 | 880c36957f7bad3621db08da9bf8facf31b253f2290c9fff6594a84a5054a539 | - |
| rpi-apt | hailo-models_1.0.0-2_all.deb | http://archive.raspberrypi.com/debian/pool/main/h/hailo-models/hailo-models_1.0.0-2_all.deb | 196118976 | 50ad50d3c8b8a7b30c52db6ceec01bed9ff466de0df5e58e7b713ff138ac0af8 | matches trixie Packages SHA256 |
| rpi-apt | hailort_4.23.0_arm64.deb | http://archive.raspberrypi.com/debian/pool/main/h/hailort/hailort_4.23.0_arm64.deb | 5603956 | b4cb173bb7fe3696c8b0783e4fb7790d4226b2c466291d89229e7500ca96884d | matches trixie Packages SHA256 |
| rpi-apt | imx500-firmware_0.FF23+3_all.deb | http://archive.raspberrypi.com/debian/pool/main/i/imx500-firmware/imx500-firmware_0.FF23+3_all.deb | 352668 | cd69ff7acc1088bda140c45efde899d5ec66755fd962e91a7cdaf7cf5613d06b | matches trixie Packages SHA256 |
| rpi-apt | imx500-models_1.0.0-1_all.deb | http://archive.raspberrypi.com/debian/pool/main/i/imx500-models/imx500-models_1.0.0-1_all.deb | 70110954 | e82a9ff55ca9514157d397bdae1ad9c63348a7c4f41caeae8c4b6ccb5d3436b3 | matches trixie Packages SHA256 |
| rpi-apt | rpicam-apps-imx500-postprocess_1.15.0-1_arm64.deb | http://archive.raspberrypi.com/debian/pool/main/r/rpicam-apps/rpicam-apps-imx500-postprocess_1.15.0-1_arm64.deb | 77472 | 3519cc82245008c7c6f3f3c57ce348cfd7d168ff81cb82200686ab318483da3e | matches trixie Packages SHA256 |

Total downloaded: 284770837 bytes

## Published model files used as the reference (declared/tflite/, not redistributed here)

| model | URL | size | sha256 |
|---|---|---|---|
| hey_jarvis | https://raw.githubusercontent.com/esphome/micro-wake-word-models/main/models/v2/hey_jarvis.tflite | 52272 | 21a7976add39ee24ec96c63d96b7aaa18e24d1d9824b963e451da8feb4b78b77 |
| hey_mycroft | https://raw.githubusercontent.com/esphome/micro-wake-word-models/main/models/v2/hey_mycroft.tflite | 57248 | c2a9b6ed51182db72e014781d5a4ece1929dc232a40b5b4be384f0295f0e1571 |
| vad | https://raw.githubusercontent.com/esphome/micro-wake-word-models/main/models/v2/vad.tflite | 34328 | 7aa4db6d5fb7c5358609f6931e7847d303c16a43d178638bc14104f50d7eff5f |
| okay_nabu | https://github.com/kahrendt/microWakeWord/releases/download/okay_nabu_20241226.3/okay_nabu.tflite | 80824 | d89128c4d16a72de429119fb2254ce46649553c2a24f5dd840175c80d7b9d094 |
| stop | https://github.com/kahrendt/microWakeWord/releases/download/stop/stop.tflite | 45744 | b5a18c4ad681a89950dfade31011e1631bdcb333e93c84519a1a63ff4f071146 |

The model manifests (`*.json`, same URLs with `.json`) are in `declared/`. All five carved models of the Voice PE image
match these files byte for byte.
