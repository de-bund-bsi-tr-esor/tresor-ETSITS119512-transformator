/*
 * Copyright (c) 2021 Federal Office for Information Security (BSI), ecsec GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

package tresor.trans.service

import io.github.oshai.kotlinlogging.KotlinLogging
import jakarta.annotation.PostConstruct
import jakarta.enterprise.context.ApplicationScoped
import jakarta.inject.Inject
import jakarta.xml.bind.JAXBContext
import jakarta.xml.bind.JAXBElement
import jakarta.xml.bind.JAXBException
import org.etsi.uri._19512.v1_1.ObjectFactory
import org.etsi.uri._19512.v1_1.ProfileType
import java.io.File
import java.io.FileInputStream
import java.io.FileNotFoundException

private val log = KotlinLogging.logger { }

/**
 *
 * @author Tobias Wich
 */
@ApplicationScoped
class ProfileSupplier {
	private lateinit var ctx: JAXBContext
	private lateinit var profile: ProfileType

	@Inject
	lateinit var cfg: ApplicationConfig

	val isTraceSupported: Boolean by lazy {
		profile
			.getOperation()
			.count { o -> o.getName() == "RetrieveTrace" } > 0
	}
	val isSearchSupported: Boolean by lazy {
		profile
			.getOperation()
			.count { o -> o.getName() == "Search" } > 0
	}
	val profileIdentifier: String by lazy {
		profile.getProfileIdentifier()
	}

	@PostConstruct
	fun initJaxb() {
		try {
			val profileInputStream = FileInputStream(File(cfg.profileFilepath()))
			ctx = JAXBContext.newInstance(ObjectFactory::class.java)

			val unmarshaller = ctx.createUnmarshaller()
			val res = unmarshaller.unmarshal(profileInputStream) as JAXBElement<ProfileType>
			profile = res.getValue()

			// access lazy properties, to fail if profile is not correct
			isTraceSupported
			isSearchSupported
			profileIdentifier
		} catch (ex: FileNotFoundException) {
			log.error { "Configured 512-profile not found." }
			throw RuntimeException("Failed to load profile.", ex)
		} catch (ex: JAXBException) {
			log.error(ex) { "Failed to load profile." }
			throw RuntimeException("Failed to load profile.", ex)
		}
	}

	fun getProfile(): ProfileType = profile.clone() as ProfileType
}
