#!/bin/sh
# Fetch the edge-AI stack planted into aarch64 benchmark variants (bench/faultbench.py).
# Runtimes: Ubuntu arm64 packages (run on an Ubuntu host; any arch works with --download-only via apt-get download
# if arm64 is enabled: sudo dpkg --add-architecture arm64). Models: public sample models. All pinned by SHA-256.
set -eu
D=${1:-data/ai}
mkdir -p "$D/debs" "$D/models" "$D/x"
cd "$D/debs"
apt-get download libonnxruntime1.23:arm64=1.23.2+dfsg-6ubuntu1 libtensorflow-lite2.14.1:arm64=2.14.1+dfsg-3build1 \
  libggml0:arm64=0.9.11-1 libllama0:arm64=8681+dfsg-1
cd ../models
curl -fsSL -o hello_world_int8.tflite https://raw.githubusercontent.com/tensorflow/tflite-micro/main/tensorflow/lite/micro/examples/hello_world/models/hello_world_int8.tflite
curl -fsSL -o person_detect.tflite https://raw.githubusercontent.com/tensorflow/tflite-micro/main/tensorflow/lite/micro/models/person_detect.tflite
curl -fsSL -o mnist-12.onnx https://huggingface.co/onnxmodelzoo/mnist-12/resolve/main/mnist-12.onnx
curl -fsSL -o stories260K.gguf https://huggingface.co/ggml-org/models/resolve/main/tinyllamas/stories260K.gguf
cd ..
sha256sum -c <<'SUMS'
55dbd75060b34c8926f3e5e1d52351ad6ec295cab0a30f269748a664609b13e8  debs/libggml0_0.9.11-1_arm64.deb
e84075b19f3092ca51003ae11a65ad55f600759823875ad381cfa5d4f334df08  debs/libllama0_8681+dfsg-1_arm64.deb
8c4fdaec5ec40a4b68bf247db1b044675f8d8990e7b7c8bf4fad15a3f769f7ee  debs/libonnxruntime1.23_1.23.2+dfsg-6ubuntu1_arm64.deb
f116c2659887e3933ccdef1964fcd8851fbf8307a899a44edd307328fa50f4f4  debs/libtensorflow-lite2.14.1_2.14.1+dfsg-3build1_arm64.deb
505ee4fae7fa46ab67bea4c08b4969eb3eb8b9114c50595ec4a29d9a27993202  models/hello_world_int8.tflite
5c688690f8bacf667d4c2074af5ad0646ca328d7ab03eccf944a65b320171bdd  models/mnist-12.onnx
808cfdfc0cf3a6fa6f6fa26bfa379ea97c16d5db7334637766e39c3408502e9d  models/person_detect.tflite
270cba1bd5109f42d03350f60406024560464db173c0e387d91f0426d3bd256d  models/stories260K.gguf
SUMS
for d in debs/*.deb; do dpkg-deb -x "$d" x/; done
echo "AI assets ready in $D (set BOMCHECK_AI_DIR=$D)"
