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
import org.apache.cxf.configuration.jsse.TLSClientParameters
import org.apache.cxf.frontend.ClientProxy
import org.apache.cxf.transport.http.HTTPConduit
import tresor.trans.service.client.ClientConfig.TLSConfig
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.security.KeyStore
import java.security.KeyStoreException
import java.security.NoSuchAlgorithmException
import java.security.UnrecoverableKeyException
import java.security.cert.CertificateException
import java.util.regex.Pattern
import javax.net.ssl.KeyManager
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.TrustManagerFactory
import kotlin.jvm.optionals.getOrNull

private val log = KotlinLogging.logger { }

/**
 *
 * @author Florian Otto
 */
object TLSProvisioning {
	@Throws(TresorTransClientConfigException::class)
	fun configure(
		client: S4,
		config: TLSConfig,
	) {
		try {
			val httpConduit = ClientProxy.getClient(client).conduit as HTTPConduit
			val tlsClientParameters = httpConduit.getTlsClientParameters() ?: TLSClientParameters()
			// tlsClientParameters.setCertAlias(config.clientCert().keyAlias());
			tlsClientParameters.setKeyManagers(createKeyManager(config))
			if (config.truststoreFilepath().isPresent) {
				tlsClientParameters.setTrustManagers(createTrustManager(config))
			}
			httpConduit.setTlsClientParameters(tlsClientParameters)
		} catch (ex: CertificateException) {
			log.error(ex) { "Error during startup" }
			throw TresorTransClientConfigException(ex)
		} catch (ex: IOException) {
			log.error(ex) { "Error during startup" }
			throw TresorTransClientConfigException(ex)
		} catch (ex: KeyStoreException) {
			log.error(ex) { "Error during startup" }
			throw TresorTransClientConfigException(ex)
		} catch (ex: NoSuchAlgorithmException) {
			log.error(ex) { "Error during startup" }
			throw TresorTransClientConfigException(ex)
		} catch (ex: UnrecoverableKeyException) {
			log.error(ex) { "Error during startup" }
			throw TresorTransClientConfigException(ex)
		}
	}

	@Throws(
		NoSuchAlgorithmException::class,
		KeyStoreException::class,
		CertificateException::class,
		IOException::class,
		UnrecoverableKeyException::class,
	)
	private fun createKeyManager(config: TLSConfig): Array<KeyManager> {
		val kf = KeyManagerFactory.getInstance("PKIX")

		val ksFile = File(config.keystoreFilepath())
		val ks = KeyStore.getInstance(determineKeystoreType(ksFile))
		val ir: InputStream = FileInputStream(ksFile)
		ks.load(ir, config.keystoreSecret().toCharArray())

		kf.init(ks, config.keystoreSecret().toCharArray())

		return kf.keyManagers
	}

	@Throws(NoSuchAlgorithmException::class, KeyStoreException::class, CertificateException::class, IOException::class)
	private fun createTrustManager(config: TLSConfig): Array<TrustManager> {
		val tf = TrustManagerFactory.getInstance("PKIX")

		val ksFile = File(config.truststoreFilepath().getOrNull() ?: throw IOException())
		val ks = KeyStore.getInstance("JKS")
		val ir: InputStream = FileInputStream(ksFile)
		ks.load(ir, null)

		tf.init(ks)

		return tf.trustManagers
	}

	@Throws(IOException::class)
	private fun determineKeystoreType(ksFile: File): String {
		val p = Pattern.compile(".*\\.(.+)")
		val match = p.matcher(ksFile.getName())
		if (match.matches()) {
			val ext = match.group(1).lowercase()

			return when (ext) {
				"p12" -> "PKCS12"
				"pfx" -> "PKCS12"
				"jks" -> "JKS"
				else -> throw IllegalStateException("Configured trust store has no supported extension")
			}
		} else {
			throw IllegalStateException("Configured trust store has no supported extension")
		}
	}
}
