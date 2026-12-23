plugins {
    // Apply the shared build logic from a convention plugin.
    // The shared code is located in `buildSrc/src/main/kotlin/kotlin-jvm.gradle.kts`.
    id("buildsrc.convention.kotlin-jvm")
}

group = "org.givashot"
version = "unspecified"

dependencies {
    implementation(project(":tls"))
    implementation(project(":tunnel-vless"))
    implementation(libs.ioNetty)
    compileOnly(libs.slf4jApi)
}
