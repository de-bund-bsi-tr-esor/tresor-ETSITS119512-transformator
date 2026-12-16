description = "TR-ESOR/PS Schema"

plugins {
	id("tresor.lib-conventions")
	id("io.quarkus")
}

sourceSets["main"].java.srcDir(layout.buildDirectory.file("generated/wsdl2java"))

dependencies {
	implementation(platform(libs.quarkus.bom))
	implementation(platform(libs.quarkus.cxf.bom))
	implementation(libs.quarkiverse.cxf)
	implementation(libs.quarkiverse.cxf.jaxb.plugins)
	implementation(libs.jaxb.adapter.threeten)
}

tasks.quarkusDependenciesBuild {
	dependsOn.add("jandex")
}

tasks.imageBuild {
	enabled = false
}

tasks.quarkusImageExtensionChecks {
	enabled = false
}
