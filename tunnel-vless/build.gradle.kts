plugins {
    kotlin("jvm")
}

group = "org.givashot"
version = "unspecified"

repositories {
    mavenCentral()
}

dependencies {
    implementation(project(":tls"))
    // Source: https://mvnrepository.com/artifact/org.bouncycastle/bctls-jdk18on
    implementation(libs.slf4jApi)
}

kotlin {
    jvmToolchain(25)
}