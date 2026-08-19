import java.net.URI
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

plugins {
    id("com.android.application")
}

val xrayVersion = "v26.7.31"
val xraySha256 = "a6b51b525b72a114c10e34288392439b1897c9ff7ce2f8afd7ffdce9d91e93b3"
val xrayAar = layout.projectDirectory.file("libs/libv2ray.aar").asFile

fun sha256(file: File): String {
    val digest = MessageDigest.getInstance("SHA-256")
    file.inputStream().use { input ->
        val buffer = ByteArray(1024 * 1024)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            digest.update(buffer, 0, read)
        }
    }
    return digest.digest().joinToString("") { "%02x".format(it) }
}

val downloadXrayCore by tasks.registering {
    group = "setup"
    description = "Downloads AndroidLibXrayLite libv2ray.aar if it is missing."
    outputs.file(xrayAar)
    outputs.upToDateWhen { xrayAar.exists() && sha256(xrayAar) == xraySha256 }

    doLast {
        if (xrayAar.exists() && sha256(xrayAar) == xraySha256) return@doLast

        xrayAar.parentFile.mkdirs()
        val url = URI("https://github.com/2dust/AndroidLibXrayLite/releases/download/$xrayVersion/libv2ray.aar").toURL()
        println("Downloading Xray core $xrayVersion ...")
        val connection = url.openConnection().apply {
            connectTimeout = 30_000
            readTimeout = 180_000
            setRequestProperty("User-Agent", "Tester1-Gradle")
        }
        connection.getInputStream().use { input ->
            Files.copy(input, xrayAar.toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        val actual = sha256(xrayAar)
        check(actual == xraySha256) {
            xrayAar.delete()
            "libv2ray.aar SHA-256 mismatch. Expected $xraySha256, got $actual."
        }
    }
}

tasks.configureEach {
    if (name == "preBuild") dependsOn(downloadXrayCore)
}

android {
    namespace = "com.tester1.vpn"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.kavira.vpn"
        minSdk = 24
        targetSdk = 37
        versionCode = 7
        versionName = "1.6.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            useLegacyPackaging = true
        }
    }
}

dependencies {
    implementation(files("libs/libv2ray.aar"))
}
