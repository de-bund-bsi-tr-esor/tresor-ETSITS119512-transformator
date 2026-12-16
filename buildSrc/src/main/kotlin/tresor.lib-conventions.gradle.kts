plugins {
	id("tresor.kotlin-conventions")
	kotlin("plugin.allopen")
	id("org.kordamp.gradle.jandex")
}

allOpen {
	annotation("jakarta.persistence.Entity")
	annotation("jakarta.ws.rs.Path")
	annotation("jakarta.enterprise.context.ApplicationScoped")
	annotation("io.quarkus.test.junit.QuarkusTest")
	annotation("io.quarkus.test.junit.QuarkusIntegrationTest")
}

tasks.withType<Test> {
	dependsOn.add("jandex")
}

tasks.withType<Javadoc> {
	dependsOn.add("jandex")
}

tasks.named("compileTestKotlin") {
	dependsOn.add("jandex")
}
