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

import jakarta.activation.DataSource
import org.apache.cxf.io.CachedOutputStream
import org.eclipse.microprofile.config.ConfigProvider
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import kotlin.jvm.optionals.getOrNull

/**
 *
 * @author Tobias Wich
 */
class TempFileDataSource(
	private val name: String?,
	private val contentType: String?,
) : DataSource {
	private val cache: CachedOutputStream = CachedOutputStream()

	constructor(contentType: String?) : this(null, contentType)

	init {
		val tmpDir =
			ConfigProvider
				.getConfig()
				.getOptionalValue("tresor.trans.application.cache-dir", String::class.java)
				.getOrNull() ?: System.getProperty("java.io.tmpdir")
		this.cache.setOutputDir(File(tmpDir))
	}

	@Throws(IOException::class)
	override fun getInputStream(): InputStream? = cache.getInputStream()

	override fun getOutputStream(): OutputStream = cache

	@Throws(IOException::class)
	fun lock() {
		cache.lockOutputStream()
	}

	override fun getContentType(): String? = contentType

	override fun getName(): String? = name
}
