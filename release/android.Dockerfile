FROM rust:1.100.1-trixie@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2 AS sdk
ADD --checksum=sha256:b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b https://services.gradle.org/distributions/gradle-9.9.4-bin.zip /tmp/gradle.zip
ADD --checksum=sha256:37607369a28c5b640b3a7998868d45898ebcb777565a0e85f9acf36f29631d2e https://dl.google.com/android/repository/platform-36_r02.zip /tmp/platform.zip
ADD --checksum=sha256:5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b https://dl.google.com/android/repository/build-tools_r36_linux.zip /tmp/build-tools.zip
RUN unzip -q /tmp/gradle.zip -d /opt && \
    mkdir -p /opt/android-sdk/platforms /opt/android-sdk/build-tools && \
    unzip -q /tmp/platform.zip -d /opt/android-sdk/platforms && \
    unzip -q /tmp/build-tools.zip -d /opt/android-sdk/build-tools && \
    mv /opt/android-sdk/build-tools/android-16 /opt/android-sdk/build-tools/36.0.0 && \
    rm /tmp/gradle.zip /tmp/platform.zip /tmp/build-tools.zip
FROM maven:3.10.2-eclipse-temurin-17@sha256:57ea536092d3bfaa7c1889c544e2428f39b7b115cddecfe4fe2b401bded0fd58
COPY --from=sdk /opt/android-sdk /opt/android-sdk
COPY --from=sdk /opt/gradle-9.9.4 /opt/gradle-9.9.4
ENV ANDROID_HOME=/opt/android-sdk GRADLE_USER_HOME=/build/.gradle
ENV PATH=/opt/gradle-9.9.4/bin:$PATH
