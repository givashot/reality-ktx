plugins {
    kotlin("jvm")
}

group = "org.givashot"
version = "unspecified"

repositories {
    mavenCentral()
}

dependencies {
    // Project "app" depends on project "utils". (Project paths are separated with ":", so ":utils" refers to the top-level "utils" project.)
    implementation(project(":tls"))
    implementation(project(":tunnel-vless"))
    implementation(libs.ioNetty)
    compileOnly(libs.slf4jApi)
}

kotlin {
    jvmToolchain(25)
}