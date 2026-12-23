FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS sdk
ADD --checksum=sha256:b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b https://services.gradle.org/distributions/gradle-9.9.4-bin.zip /tmp/gradle.zip
ADD --checksum=sha256:840b23e827f96e64aea4c89a1194aac3dc5f6bad37edb231c5c795d890330e8d https://dl.google.com/android/repository/platform-37.0_r02.zip /tmp/platform.zip
ADD --checksum=sha256:01af179347cbcd9c208b7f8171f7b21f6dd1d2f85bcd15e88caa51d5d7b86060 https://dl.google.com/android/repository/build-tools_r37_linux.zip /tmp/build-tools.zip
# sdkmanager would describe each package in a package.xml. From the archives alone, the Android
# plugin finds the platform only when its API level is a whole number.
RUN unzip -q /tmp/gradle.zip -d /opt && \
    mkdir -p /opt/android-sdk/platforms /opt/android-sdk/build-tools && \
    unzip -q /tmp/platform.zip -d /opt/android-sdk/platforms && \
    sed -i 's/^AndroidVersion\.ApiLevel=37\.0$/AndroidVersion.ApiLevel=37/' /opt/android-sdk/platforms/android-37.0/source.properties && \
    unzip -q /tmp/build-tools.zip -d /opt/android-sdk/build-tools && \
    mv /opt/android-sdk/build-tools/android-37.0 /opt/android-sdk/build-tools/37.0.0 && \
    rm /tmp/gradle.zip /tmp/platform.zip /tmp/build-tools.zip
FROM maven:3.10.3-eclipse-temurin-17@sha256:82f665df438fc87e2e50e7d04c347f3574125fceb384b7864942ecfffd3113d1
COPY --from=sdk /opt/android-sdk /opt/android-sdk
COPY --from=sdk /opt/gradle-9.9.4 /opt/gradle-9.9.4
ENV ANDROID_HOME=/opt/android-sdk GRADLE_USER_HOME=/build/.gradle
ENV PATH=/opt/gradle-9.9.4/bin:$PATH
