pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
// wifipad-mod: foojay-resolver-convention settings plugin removed for CI.
// It only registers a JDK toolchain download repository; the plugin marker
// artifact failed to resolve on GitHub Actions runners (runs #6 attempts
// 1+2, identical UnknownPluginException), while every toolchain in this
// project requests Java 17, which CI installs explicitly via setup-java.
// The Gradle daemon JVM criteria in gradle/gradle-daemon-jvm.properties
// carries its own direct toolchain URLs and does not need this plugin.

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "OpenNOWAndroid"
include(":app")
