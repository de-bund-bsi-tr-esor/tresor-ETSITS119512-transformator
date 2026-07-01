import org.gradle.api.artifacts.VersionCatalogsExtension

fun VersionCatalogsExtension.getVersionFromCatalog(versionName: String) =
	find("libs")
		.orElse(null)
		?.findVersion(versionName)
		?.orElse(null)
		?.requiredVersion
		?: throw IllegalArgumentException("Version ($versionName) is not specified in version catalog")
