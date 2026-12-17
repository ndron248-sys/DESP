plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val despServerUrl = (project.findProperty("DESP_SERVER_URL") as String?) ?: "https://desp.example"

android {
    namespace = "app.desp.messenger"
    compileSdk = 35

    defaultConfig {
        applicationId = "app.desp.messenger"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
        buildConfigField("String", "DESP_SERVER_URL", "\"${despServerUrl.trimEnd('/') }\"")
    }

    buildFeatures { buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}
