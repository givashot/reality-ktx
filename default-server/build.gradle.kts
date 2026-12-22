plugins {
    // Apply the shared build logic from a convention plugin.
    // The shared code is located in `buildSrc/src/main/kotlin/kotlin-jvm.gradle.kts`.
    id("buildsrc.convention.kotlin-jvm")
    application
}

group = "org.givashot"
version = "unspecified"

repositories {
    mavenCentral()
}

dependencies {
    implementation(project(":reality-vless-vision"))
    implementation(project(":utils"))
    // Source: https://mvnrepository.com/artifact/org.bouncycastle/bctls-jdk18on
    implementation(libs.slf4jApi)
    implementation(libs.logbackClassic)
    // Source: https://mvnrepository.com/artifact/com.sksamuel.hoplite/hoplite-yaml
    implementation(libs.hopliteYaml)
    implementation(libs.lettuce) {
        exclude(group = "io.netty")
    }
    implementation(libs.rabbitmqClient)
    implementation(libs.jacksonDatabind)
    implementation(libs.caffeine)
}

kotlin {
    jvmToolchain(25)
}

application {
    // Define the Fully Qualified Name for the application main class
    // (Note that Kotlin compiles `App.kt` to a class with FQN `com.example.app.AppKt`.)
    mainClass = "org.givashot.defaultserver.DefaultRealityServerKt"
}