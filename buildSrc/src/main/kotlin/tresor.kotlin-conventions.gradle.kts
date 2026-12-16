import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
	kotlin("jvm")
	id("tresor.ktlint-conventions")
}

val javaToolchain = versionCatalogs.getVersionFromCatalog("java-toolchain")
val javaTarget = versionCatalogs.getVersionFromCatalog("java-target")
val testHeapSize: Provider<String> = providers.gradleProperty("testHeapSize")

kotlin {
	java {
		consistentResolution {
			useCompileClasspathVersions()
		}
	}
	jvmToolchain {
		languageVersion = JavaLanguageVersion.of(javaToolchain)
	}
}

tasks.test {
	useJUnitPlatform()
}

tasks.withType<Test> {
	maxHeapSize = testHeapSize.get()
}

tasks.withType<JavaCompile> {
	sourceCompatibility = javaTarget
	targetCompatibility = javaTarget
}

tasks.withType<org.jetbrains.kotlin.gradle.tasks.KotlinCompile> {
	compilerOptions {
		javaParameters = true
		jvmTarget = JvmTarget.fromTarget(javaTarget)
	}
}
