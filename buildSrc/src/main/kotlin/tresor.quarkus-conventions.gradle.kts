import java.text.SimpleDateFormat
import java.util.Date
import java.util.TimeZone

plugins {
	id("tresor.kotlin-conventions")
	kotlin("plugin.allopen")
	id("io.quarkus")
}

val javaToolchain = versionCatalogs.getVersionFromCatalog("java-toolchain")
quarkus {
	buildForkOptions {
		val launcher =
			javaToolchains.launcherFor {
				languageVersion = JavaLanguageVersion.of(javaToolchain)
			}
		val javaBin = launcher.map { it.executablePath.asFile.absolutePath }
		javaBin.orNull?.let { executable = it }
	}

	quarkusBuildProperties.let {
		val tag = System.getenv()["TAG"] ?: "latest-dev"

		val dataformatRfc3339 = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSSZ")
		dataformatRfc3339.timeZone = TimeZone.getTimeZone("UTC")
		val buildTime = dataformatRfc3339.format(Date())
		val labels = mutableMapOf<String, String>()
		labels.put("build-date", buildTime)
		labels.put("org.opencontainers.image.created", buildTime)
		labels.put("name", project.name)
		labels.put(
			"org.opencontainers.image.description",
			"The microservice '${project.name}' as a component of the ETSI TS119512 TR-ESOR Transformator.",
		)
		labels.put(
			"org.opencontainers.image.documentation",
			"https://github.com/de-bund-bsi-tr-esor/tresor-ETSITS119512-transformator",
		)
		labels.put(
			"org.opencontainers.image.source",
			"https://github.com/de-bund-bsi-tr-esor/tresor-ETSITS119512-transformator",
		)
		labels.put("org.opencontainers.image.title", "tresor-ETSITS119512-transformator/${project.name}")
		labels.put("org.opencontainers.image.url", "https://github.com/de-bund-bsi-tr-esor/tresor-ETSITS119512-transformator")
		labels.put("org.opencontainers.image.vendor", "ecsec GmbH")
		labels.put("vendor", "ecsec GmbH")
		labels.put("summary", "The microservice '${project.name}' as a component of the ETSI TS119512 TR-ESOR Transformator.")
		labels.put("url", "https://github.com/de-bund-bsi-tr-esor/tresor-ETSITS119512-transformator")
		labels.put("org.opencontainers.image.version", tag)
		labels.put("version", tag)

		for ((key, value) in labels) {

			set("container-image.labels.\"$key\"", value)
		}
	}
}

allOpen {
	annotation("jakarta.persistence.Entity")
	annotation("jakarta.persistence.Embeddable")
	annotation("jakarta.ws.rs.Path")
	annotation("jakarta.jws.WebService")
	annotation("jakarta.enterprise.context.ApplicationScoped")
	annotation("io.quarkus.test.junit.QuarkusTest")
	annotation("io.quarkus.test.junit.QuarkusIntegrationTest")
}

tasks.withType<Test> {
	systemProperty("java.util.logging.manager", "org.jboss.logmanager.LogManager")
}
