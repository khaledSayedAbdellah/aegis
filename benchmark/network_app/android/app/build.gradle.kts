import groovy.json.JsonSlurper

plugins {
    id("com.android.application")
    id("dev.flutter.flutter-gradle-plugin")
}

// Android reads the network security config as a compiled resource, not at run
// time, so it is made here from the same assets/pins.json the app reads.
val pins = JsonSlurper().parse(file("../../assets/pins.json")) as Map<*, *>
val pinnedResources = layout.buildDirectory.dir("generated/pins/res").get().asFile
File(pinnedResources, "xml/network_security_config.xml").apply {
    parentFile.mkdirs()
    writeText(
        listOf("example.org", "www.example.org").joinToString(
            separator = "\n",
            prefix = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<network-security-config>\n",
            postfix = "\n</network-security-config>\n",
        ) { host ->
            val pin = (pins[host] as Map<*, *>)["publicKey"]
            """
            <domain-config>
                <domain includeSubdomains="false">$host</domain>
                <pin-set><pin digest="SHA-256">$pin</pin></pin-set>
            </domain-config>
            """.trimIndent()
        },
    )
}

android {
    namespace = "dev.aegis.benchmark.network_app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        applicationId = "dev.aegis.benchmark.network_app"
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    sourceSets["main"].res.srcDir(pinnedResources)

    lint {
        // One pin per host: the file is updated before every build.
        disable += "MissingBackupPin"
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

dependencies {
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
}

flutter {
    source = "../.."
}
