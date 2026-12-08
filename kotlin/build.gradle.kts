// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

plugins {
    kotlin("jvm") version "2.4.21"
    application
    id("io.gitlab.arturbosch.detekt") version "1.23.8"
}

group = "ca.blackcatinformatics"
version = "1.0.0-rc.1"

kotlin {
    jvmToolchain(21)
}

application {
    mainClass.set("ca.blackcatinformatics.gts.cli.MainKt")
}

dependencies {
    implementation("com.github.luben:zstd-jni:1.5.7-6")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcpg-jdk18on:1.87")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")

    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform()
    // The read conformance test holds the large capacity inputs of the corpus in memory.
    maxHeapSize = "12g"
    // The read conformance test runs one part of the corpus when given -DreadConformancePart=P3.
    for (name in listOf("readConformancePart", "readConformanceManifest", "readConformanceDump", "readConformanceAbsent")) {
        System.getProperty(name)?.let { systemProperty(name, it) }
    }
}

detekt {
    buildUponDefaultConfig = true
    config.setFrom(files("config/detekt.yml"))
    allRules = false
}

// Every generated JAR/distribution preserves the complete first-party offer.
tasks.processResources {
    from(rootProject.projectDir.parentFile) {
        include("LICENSE-MIT", "LICENSE-APACHE", "LICENSE-MULAN")
        into("META-INF/licenses/gmeow-gts")
    }
}
