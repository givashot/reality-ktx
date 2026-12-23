plugins {
    // Apply the shared build logic from a convention plugin.
    // The shared code is located in `buildSrc/src/main/kotlin/kotlin-jvm.gradle.kts`.
    id("buildsrc.convention.kotlin-jvm")
}

group = "org.givashot"
version = "unspecified"

dependencies {
    implementation(project(":tls"))
    // Source: https://mvnrepository.com/artifact/org.bouncycastle/bctls-jdk18on
    compileOnly(libs.slf4jApi)
}
