# The same compiler image is used by local rebuilds and GitHub builds.
FROM node:26.15.1-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS node
FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS common
RUN rustup set auto-self-update disable && rustup component add llvm-tools-preview
# Each Cargo tool is its crate archive by digest, built with the dependencies of the archive's
# own lock file, which names their digests.
ADD --checksum=sha256:fb53604bb3adb21bf08e2ba8277a9b6aa33e3d67345adf53f9889a71b3978cf2 https://static.crates.io/crates/cargo-auditable/cargo-auditable-0.7.8.crate /tmp/cargo-auditable.crate
RUN mkdir /tmp/cargo-auditable && tar -xzf /tmp/cargo-auditable.crate --strip-components=1 -C /tmp/cargo-auditable && \
    cargo install --locked --path /tmp/cargo-auditable && rm -rf /tmp/cargo-auditable /tmp/cargo-auditable.crate
RUN curl --fail --location --silent --show-error --retry 5 --retry-all-errors \
    https://files.pythonhosted.org/packages/ae/83/053f3eece3143fa1cea89f237570664875fc57f6d5627f5810bce95856f3/maturin-1.17.0-py3-none-manylinux2010_x86_64.manylinux_2_12_x86_64.musllinux_1_1_x86_64.whl \
    --output /tmp/maturin.whl && \
    echo 'cb2693312e57dd97d291f8c6bad9527959ae887aeb121432367be487d45c0f07  /tmp/maturin.whl' | sha256sum --check && \
    python3 -c 'import zipfile; z=zipfile.ZipFile("/tmp/maturin.whl"); p=next(p for p in z.namelist() if p.endswith(".data/scripts/maturin")); open("/usr/local/bin/maturin", "wb").write(z.read(p))' && \
    chmod 755 /usr/local/bin/maturin && rm /tmp/maturin.whl
ENV TZ=UTC LC_ALL=C.UTF-8 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
WORKDIR /build/source
ENTRYPOINT ["python3", "release/build_native.py"]

FROM common AS linux
RUN rustup target add x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-musl
# The Zig Software Foundation publishes each Zig release on PyPI too, which suits automated
# downloads better than ziglang.org.
ADD --checksum=sha256:ea6cc5d87b033cf0aedfbc8f9549a908cae6c50ac31f1698188fa48a74524b54 https://files.pythonhosted.org/packages/59/e3/2a34676370a11c36b7cd04ffb2439c1089c0530cf4b01408c77cf7f8d9c3/ziglang-0.17.1-py3-none-manylinux_2_12_x86_64.manylinux2010_x86_64.musllinux_1_1_x86_64.whl /tmp/zig.whl
RUN unzip -q /tmp/zig.whl 'ziglang/*' -d /opt && ln -s /opt/ziglang/zig /usr/local/bin/zig && rm /tmp/zig.whl
ADD --checksum=sha256:35e0d2acd61e53638f9397453cd24981324fce72485f3278d12d45453706145b https://static.crates.io/crates/cargo-zigbuild/cargo-zigbuild-0.25.0.crate /tmp/cargo-zigbuild.crate
RUN mkdir /tmp/cargo-zigbuild && tar -xzf /tmp/cargo-zigbuild.crate --strip-components=1 -C /tmp/cargo-zigbuild && \
    cargo install --locked --path /tmp/cargo-zigbuild && rm -rf /tmp/cargo-zigbuild /tmp/cargo-zigbuild.crate

FROM common AS windows
ADD --checksum=sha256:87336eba53b4acfe917424ab5d500d2b0054d9f5148d35c2273ccf2cfb712f0d https://www.nasm.us/pub/nasm/releasebuilds/3.02/nasm-3.02.tar.xz /tmp/nasm.tar.xz
RUN tar -xJf /tmp/nasm.tar.xz -C /tmp && cd /tmp/nasm-3.02 && \
    ./configure && make -j4 nasm && install -m755 nasm /usr/local/bin/nasm && \
    rm -rf /tmp/nasm-3.02 /tmp/nasm.tar.xz
RUN rustup target add x86_64-pc-windows-gnullvm aarch64-pc-windows-gnullvm
ADD --checksum=sha256:7f4e94c4c3a22644d55d161c15c3c0cb4aae2373a83af87e460bb8c0af7058be https://github.com/mstorsjo/llvm-mingw/releases/download/20261215/llvm-mingw-20261215-ucrt-ubuntu-22.04-x86_64.tar.xz /tmp/llvm-mingw.tar.xz
RUN mkdir /opt/llvm-mingw && tar -xJf /tmp/llvm-mingw.tar.xz --strip-components=1 -C /opt/llvm-mingw && rm /tmp/llvm-mingw.tar.xz

FROM common AS android
RUN rustup target add aarch64-linux-android x86_64-linux-android
ADD --checksum=sha256:903cc87cda6ab7a2ff82a74065e1c2ae5baa869546b32eb4aacabcc6ed5a670f https://static.crates.io/crates/cargo-ndk/cargo-ndk-4.1.2.crate /tmp/cargo-ndk.crate
RUN mkdir /tmp/cargo-ndk && tar -xzf /tmp/cargo-ndk.crate --strip-components=1 -C /tmp/cargo-ndk && \
    cargo install --locked --path /tmp/cargo-ndk && rm -rf /tmp/cargo-ndk /tmp/cargo-ndk.crate
ADD --checksum=sha256:753611f410d002cfcd3f3dc2ef49aad532089d3180b436c060a90bf0fcb64df2 https://dl.google.com/android/repository/android-ndk-r30-linux.zip /tmp/ndk.zip
RUN unzip -q /tmp/ndk.zip -d /opt && rm /tmp/ndk.zip
ENV ANDROID_NDK_HOME=/opt/android-ndk-r30

FROM common AS portable
COPY --from=node /usr/local/ /usr/local/
RUN rustup target add wasm32-unknown-unknown
ADD --checksum=sha256:c37f6904387d19a319525c74af274c73912f3871c35555aa49f3ea64ebb2fc7a https://static.crates.io/crates/wasm-bindgen-cli/wasm-bindgen-cli-0.2.130.crate /tmp/wasm-bindgen-cli.crate
RUN mkdir /tmp/wasm-bindgen-cli && tar -xzf /tmp/wasm-bindgen-cli.crate --strip-components=1 -C /tmp/wasm-bindgen-cli && \
    cargo install --locked --path /tmp/wasm-bindgen-cli && rm -rf /tmp/wasm-bindgen-cli /tmp/wasm-bindgen-cli.crate
ENTRYPOINT ["python3", "release/build_portable.py"]
