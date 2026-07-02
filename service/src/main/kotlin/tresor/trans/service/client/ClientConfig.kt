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

import io.smallrye.config.ConfigMapping
import java.time.Duration
import java.util.Optional

/**
 *
 * @author Florian Otto
 */
@ConfigMapping(prefix = "tresor.trans.client")
interface ClientConfig {
	fun tlsConfig(): Optional<TLSConfig>

	fun samlEcpConfig(): Optional<SamlEcpConfig>

	fun mtomThreshold(): Optional<Int>

	fun mtomDirectory(): Optional<String>

	fun schemaValidation(): Optional<String>

	interface SamlEcpConfig {
		fun tokenElement(): String

		fun authnUrl(): String

		fun ecpUrl(): String

		fun acsUrl(): String

		fun user(): String

		fun pass(): String

		fun tokenValidity(): Duration
	}

	interface TLSConfig {
		fun keystoreFilepath(): String

		fun keystoreSecret(): String

		fun truststoreFilepath(): Optional<String>
	}
}
