description = "Transformator Service"

plugins {
	id("tresor.quarkus-conventions")
}

dependencies {
	implementation(platform(libs.quarkus.bom))
	implementation(platform(libs.quarkus.cxf.bom))

	implementation(libs.bundles.quarkusBuild)
	implementation(libs.bundles.quarkusBasics)

	implementation(libs.quarkiverse.cxf)
	implementation(libs.quarkiverse.cxf.security)
	implementation(libs.quarkiverse.cxf.jaxb.plugins)

	implementation(libs.quarkus.rest.jackson)
	implementation(libs.quarkus.restclient.jackson)

	// TODO: try to replace with jackson, jsonb seems to be used very little
	implementation(libs.quarkus.jsonb)

// // 	implementation(libs.kotlin.coroutines.core)
// // 	implementation(libs.bundles.quarkusRestclientKotlinserde)
// 	implementation(libs.quarkus.picocli)
// // 	implementation(libs.mordant)
// //
// // 	implementation(libs.kotlin.csv)
// // 	implementation(libs.jexer)
// // 	implementation(libs.quarkus.awt)

	implementation(project(":wsdl"))

// 	testImplementation(libs.bundles.testBasics)
// 	testImplementation(libs.quarkus.junit)
}
