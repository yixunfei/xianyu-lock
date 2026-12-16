allprojects {
    repositories {
        google()
        mavenCentral()
    }
}

// file_picker 11 detects AGP 9 and assumes built-in Kotlin. This project
// still uses the external Kotlin plugin alongside its other Flutter plugins.
project(":file_picker") {
    pluginManager.withPlugin("com.android.library") {
        if (providers.gradleProperty("android.builtInKotlin").orNull == "false") {
            pluginManager.apply("org.jetbrains.kotlin.android")
            extensions.configure<org.jetbrains.kotlin.gradle.dsl.KotlinAndroidProjectExtension> {
                compilerOptions.jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
            }
        }
    }
}

val newBuildDir: Directory =
    rootProject.layout.buildDirectory
        .dir("../../build")
        .get()
rootProject.layout.buildDirectory.value(newBuildDir)

subprojects {
    val newSubprojectBuildDir: Directory = newBuildDir.dir(project.name)
    project.layout.buildDirectory.value(newSubprojectBuildDir)
}
subprojects {
    project.evaluationDependsOn(":app")
}

tasks.register<Delete>("clean") {
    delete(rootProject.layout.buildDirectory)
}
