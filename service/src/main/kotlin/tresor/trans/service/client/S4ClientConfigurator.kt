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

package tresor.trans.service.client

import de.bund.bsi.tr_esor.api._1_3.S4
import io.github.oshai.kotlinlogging.KotlinLogging
import jakarta.enterprise.context.ApplicationScoped
import jakarta.inject.Inject
import org.apache.cxf.annotations.SchemaValidation.SchemaValidationType
import org.apache.cxf.endpoint.Client
import org.apache.cxf.frontend.ClientProxy
import tresor.trans.service.ApplicationConfig
import kotlin.jvm.optionals.getOrNull

private val log = KotlinLogging.logger { }

/**
 *
 * @author Florian Otto
 */
@ApplicationScoped
class S4ClientConfigurator {
	@Inject
	lateinit var clientConfig: ClientConfig

	@Inject
	lateinit var appConfig: ApplicationConfig

	@Throws(TresorTransClientConfigException::class)
	fun configure(client: S4) {
		val prox = ClientProxy.getClient(client)

		configureMtom(prox)
		configureSchemaValidation(prox)
		configureAuthentication(client)
	}

	private fun configureMtom(prox: Client) {
		appConfig.mtomThreshold().getOrNull()?.let { v ->
			val db = prox.endpoint.service.dataBinding
			log.info { "Setting client MTOM threshold to: $v" }
			db.mtomThreshold = v
		}
		appConfig.cacheDir().getOrNull()?.let { v ->
			log.info { "Setting client MTOM directory to: $v" }
			prox.responseContext["attachment-directory"] = v
		}
	}

	private fun configureSchemaValidation(prox: Client) {
		clientConfig
			.schemaValidation()
			.getOrNull()
			?.let { v ->
				val schemeValidationTypeStr =
					when (v.uppercase()) {
						"TRUE" -> "BOTH"
						"FALSE" -> "NONE"
						else -> v
					}
				val schemeValidationType = SchemaValidationType.valueOf(schemeValidationTypeStr)

				if (schemeValidationType in
					setOf(SchemaValidationType.OUT, SchemaValidationType.REQUEST, SchemaValidationType.BOTH)
				) {
					prox.requestContext["schema-validation-enabled"] = "true"
				}

				if (schemeValidationType in
					setOf(SchemaValidationType.IN, SchemaValidationType.RESPONSE, SchemaValidationType.BOTH)
				) {
					prox.responseContext["schema-validation-enabled"] = "true"
				}
			}

		prox.requestContext.forEach { (k, v) -> log.debug { "reqcontext option: $k -> $v " } }
		prox.responseContext.forEach { (k, v) -> log.debug { "respcontext option: $k -> $v " } }
	}

	@Throws(TresorTransClientConfigException::class)
	private fun configureAuthentication(client: S4) {
		if (clientConfig.tlsConfig().isPresent) {
			TLSProvisioning.configure(client, clientConfig.tlsConfig().get())
		} else if (clientConfig.samlEcpConfig().isPresent) {
			SamlEcpProvisioning.configure(client, clientConfig.samlEcpConfig().get())
		}
	}
}
