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
class AttachementMemoryThresholdConfigValue : java.lang.Number() {
	private val configValue =
		ConfigProvider
			.getConfig()
			.getOptionalValue("tresor.trans.application.mtom-threshold", Int::class.java)
			.getOrNull() ?: 0

	override fun intValue(): Int = this.configValue

	override fun longValue(): Long = this.configValue.toLong()

	override fun floatValue(): Float = this.configValue.toFloat()

	override fun doubleValue(): Double = this.configValue.toDouble()
}
