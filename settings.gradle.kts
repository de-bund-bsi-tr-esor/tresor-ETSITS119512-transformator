pluginManagement {
	repositories {
		mavenCentral()
		gradlePluginPortal()
	}
}

dependencyResolutionManagement {
	repositories {
		mavenCentral()
		// mavenLocal()
		maven {
			name = "Shibboleth Repository"
			url = uri("https://build.shibboleth.net/maven/releases/")
		}
	}
}

rootProject.name = "TR-ESOR Transformator"

include("wsdl")
include("service")
