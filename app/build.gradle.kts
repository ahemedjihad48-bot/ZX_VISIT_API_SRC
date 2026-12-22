plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val expectedCertHash: String = (project.findProperty("ZX_CERT_SHA256") as String?) ?: ""

android {
    namespace = "com.zx.visit"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.zx.visit"
        minSdk = 24
        targetSdk = 34
        versionCode = 4
        versionName = "4.0"

        ndk {
            abiFilters += listOf("armeabi-v7a", "arm64-v8a")
        }

        externalNativeBuild {
            cmake {
                val flags = mutableListOf("-O3", "-fvisibility=hidden", "-fno-rtti", "-fno-exceptions")
                val cleanHash = expectedCertHash.trim().replace(":", "").uppercase()
                if (cleanHash.isNotEmpty()) {
                    flags += "-DZX_CERT_HASH=$cleanHash"
                }
                cppFlags += flags
            }
        }
    }

    signingConfigs {
        create("release") {
            val ksPath = System.getenv("ZX_KEYSTORE_PATH")
            if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
                storeFile = file(ksPath)
                storePassword = System.getenv("ZX_KEYSTORE_PASS") ?: ""
                keyAlias = System.getenv("ZX_KEY_ALIAS") ?: ""
                keyPassword = System.getenv("ZX_KEY_PASS") ?: ""
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            isDebuggable = false
            isJniDebuggable = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            val ksPath = System.getenv("ZX_KEYSTORE_PATH")
            if (!ksPath.isNullOrBlank() && file(ksPath).exists()) {
                signingConfig = signingConfigs.getByName("release")
            }
        }
        debug {
            isMinifyEnabled = false
            isDebuggable = true
        }
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        viewBinding = true
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
}
