import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "org.sepehr.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.sepehr.app"
        minSdk = 26
        targetSdk = 35
        versionCode = 1020
        versionName = "0.10.2"
    }

    val ksPath = System.getenv("SEPEHR_KEYSTORE_PATH")
    val ksPass = System.getenv("SEPEHR_KEYSTORE_PASS")
    val ksAlias = System.getenv("SEPEHR_KEY_ALIAS")
    val ksKeyPass = System.getenv("SEPEHR_KEY_PASS") ?: ksPass

    signingConfigs {
        create("release") {
            if (!ksPath.isNullOrBlank() && File(ksPath).isFile && !ksPass.isNullOrBlank() && !ksAlias.isNullOrBlank()) {
                storeFile = File(ksPath)
                storePassword = ksPass
                keyAlias = ksAlias
                keyPassword = ksKeyPass
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            val relSigning = signingConfigs.getByName("release")
            if (relSigning.storeFile != null) {
                signingConfig = relSigning
            }
        }
        debug {
            isDebuggable = true
        }
    }

    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64")
            isUniversalApk = true
        }
    }

    packaging {
        jniLibs {
            // Required on Android 10+ so libaether.so and libpsiphon.so extract to
            // nativeLibraryDir with execute permission (W^X / noexec workaround).
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    lint {
        abortOnError = false
        checkReleaseBuilds = false
    }
}

val abiVersionOffsets = mapOf(
    "armeabi-v7a" to 1,
    "arm64-v8a" to 2,
    "x86_64" to 3
)
androidComponents {
    onVariants { variant ->
        variant.outputs.forEach { output ->
            val abi = output.filters.find {
                it.filterType == com.android.build.api.variant.FilterConfiguration.FilterType.ABI
            }?.identifier
            output.versionCode.set(1020 + (abiVersionOffsets[abi] ?: 0))
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.webkit:webkit:1.12.1")
}
