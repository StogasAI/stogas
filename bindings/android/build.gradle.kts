import groovy.json.JsonSlurper

plugins {
    id("com.android.library") version "9.5.3"
    id("maven-publish")
}

group = "ai.stogas"
version = (JsonSlurper().parse(file("../../package.json")) as Map<*, *>)["version"] as String

android {
    namespace = "ai.stogas"
    compileSdk = 37
    buildToolsVersion = "37.0.0"
    defaultConfig {
        minSdk = 26
        // Without this, only an app that compiles against our compileSdk or later could use the
        // package, which needs nothing newer than its minSdk.
        aarMetadata { minCompileSdk = 26 }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // Symbols are preserved by the native producer and shipped separately.
    packaging { jniLibs.keepDebugSymbols.add("**/*.so") }
    publishing { singleVariant("release") { withSourcesJar(); withJavadocJar() } }
}

// The license texts, which the repository keeps at its root, as Java resources in a directory of
// their own, so an app that merges several libraries' files keeps each library's.
abstract class Licenses : DefaultTask() {
    @get:InputFiles abstract val texts: ConfigurableFileCollection
    @get:OutputDirectory abstract val output: DirectoryProperty

    @TaskAction
    fun copy() {
        val directory = output.get().dir("META-INF/stogas").asFile
        directory.deleteRecursively()
        texts.forEach { it.copyTo(directory.resolve(it.name)) }
    }
}

val licenses = tasks.register<Licenses>("licenses") {
    texts.from("../../LICENSE", "../../THIRD-PARTY-NOTICES")
}

androidComponents {
    onVariants { variant ->
        variant.sources.java?.addStaticSourceDirectory("../java/src/main/java")
        variant.sources.resources?.addGeneratedSourceDirectory(licenses, Licenses::output)
    }
}

dependencies {
    api("net.java.dev.jna:jna:5.19.1@aar")
    implementation("com.fasterxml.jackson.core:jackson-databind:2.21.10")
}

// gradle.lockfile pins what consumers install with the SDK, transitive dependencies included, so
// scanners can read it. `gradle dependencies --configuration releaseRuntimeClasspath --write-locks`
// updates it after a dependency changes.
configurations.matching { it.name == "releaseRuntimeClasspath" }.configureEach {
    resolutionStrategy.activateDependencyLocking()
}

// gradle/verification-metadata.xml lists the SHA-256 of every file that the build downloads, plugins
// included, and Gradle refuses any other. After a dependency or a plugin changes, delete it and
// write it again with `gradle --write-verification-metadata sha256
// publishReleasePublicationToSdkRepository`: on Linux x86-64, where releases are built, because the
// Android build tools differ by platform, and with an empty Gradle cache, because Gradle lists only
// the files that it reads anew.

tasks.withType<AbstractArchiveTask>().configureEach {
    isPreserveFileTimestamps = false
    isReproducibleFileOrder = true
}

publishing {
    repositories {
        maven {
            name = "Sdk"
            url = uri(layout.buildDirectory.dir("repository"))
        }
    }
    publications {
        register<MavenPublication>("release") {
            artifactId = "stogas-android"
            pom {
                name.set("Stogas Android SDK")
                description.set("Verified confidential HTTP transport backed by Rust.")
                url.set("https://github.com/StogasAI/stogas")
                licenses { license { name.set("Apache-2.0"); url.set("https://www.apache.org/licenses/LICENSE-2.0") } }
                developers { developer { id.set("StogasAI"); name.set("Stogas LLC"); url.set("https://stogas.ai") } }
                scm { connection.set("scm:git:https://github.com/StogasAI/stogas.git"); url.set("https://github.com/StogasAI/stogas") }
            }
            afterEvaluate { from(components["release"]) }
        }
    }
}
