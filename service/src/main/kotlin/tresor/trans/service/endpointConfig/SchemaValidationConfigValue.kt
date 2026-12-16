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

package tresor.trans.service.endpointConfig

import org.eclipse.microprofile.config.ConfigProvider
import kotlin.jvm.optionals.getOrNull

/**
 *
 * @author Florian Otto
 */
class SchemaValidationConfigValue {
	private val configValue: String =
		ConfigProvider
			.getConfig()
			.getOptionalValue("tresor.trans.endpoint.schema-validation-enabled", String::class.java)
			.getOrNull() ?: "NONE"

	override fun toString(): String = this.configValue
}
