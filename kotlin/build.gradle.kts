// SPDX-FileCopyrightText: 2026 Blackcat Informatics Inc. <paudley@blackcatinformatics.ca>
// SPDX-License-Identifier: MIT OR Apache-2.0 OR MulanPSL-2.0

plugins {
    kotlin("jvm") version "2.5.0"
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
    implementation("com.github.luben:zstd-jni:1.6.0-1")
    implementation("net.java.dev.jna:jna:5.19.1")
    implementation("org.bouncycastle:bcprov-jdk18on:1.87")
    implementation("org.bouncycastle:bcpg-jdk18on:1.87")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.13.0")

    testImplementation(kotlin("test"))
}

tasks.test {
    useJUnitPlatform { excludeTags("heavy") }
    exclude("**/ReadConformanceTest.class", "**/ReferenceStorageTest.class")
}

// Cases whose inputs exceed one JVM array (2 GiB) take tens of seconds each. They run by hand.
val heavyTest = tasks.register<Test>("heavyTest") {
    description = "Run the cases tagged heavy, which the default test task leaves out."
    group = "verification"
    dependsOn(tasks.testClasses)
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = sourceSets.test.get().runtimeClasspath
    useJUnitPlatform { includeTags("heavy") }
}

// P7 §4.4 fixes the encoder used by storage-verification vectors to libzstd 1.5.7 on x86-64.
val referenceZstd = configurations.create("referenceZstd")
dependencies.add(referenceZstd.name, "com.github.luben:zstd-jni:1.5.7-29")

val referenceProfileTest = tasks.register<Test>("referenceProfileTest") {
    maxHeapSize = "1536m"
    description = "Verify the profile corpus in a JVM with the P7 reference encoder."
    dependsOn(tasks.testClasses)
    testClassesDirs = sourceSets.test.get().output.classesDirs
    classpath = files(sourceSets.test.get().runtimeClasspath.filterNot { it.name.startsWith("zstd-jni-") }, referenceZstd)
    if (System.getenv("GTS_V2_CORPUS") != null || System.getenv("READ_CONFORMANCE_MANIFEST") != null) {
        outputs.upToDateWhen { false }
    } else {
        inputs.dir(rootProject.projectDir.parentFile.resolve("vectors/v2"))
    }
    include("**/ReadConformanceTest.class", "**/ReferenceStorageTest.class")
    useJUnitPlatform()
}

tasks.test { dependsOn(referenceProfileTest) }

// Runs the read vectors of a work list (scripts/v2_read_work.py) on the P7 reference encoder, as referenceProfileTest does.
val observeReads = tasks.register<JavaExec>("observeReads") {
    description = "Write the observations of a read work list (--args=\"WORK_TSV OBSERVATIONS_JSONL\")."
    group = "verification"
    dependsOn(tasks.testClasses)
    mainClass.set("ca.blackcatinformatics.gts.tools.ObserveReadsKt")
    classpath = files(sourceSets.test.get().runtimeClasspath.filterNot { it.name.startsWith("zstd-jni-") }, referenceZstd)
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
