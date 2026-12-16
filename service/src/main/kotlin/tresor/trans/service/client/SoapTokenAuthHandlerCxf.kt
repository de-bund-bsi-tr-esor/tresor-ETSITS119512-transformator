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

import io.github.oshai.kotlinlogging.KotlinLogging
import jakarta.xml.bind.JAXBException
import org.apache.cxf.binding.soap.SoapMessage
import org.apache.cxf.headers.Header
import org.apache.cxf.interceptor.Fault
import org.apache.cxf.jaxb.JAXBDataBinding
import org.apache.cxf.phase.AbstractPhaseInterceptor
import org.apache.cxf.phase.Phase
import tresor.trans.service.client.ClientConfig.SamlEcpConfig
import javax.xml.namespace.QName

private val log = KotlinLogging.logger { }

/**
 *
 * @author Tobias Wich
 */
class SoapTokenAuthHandlerCxf(
	config: SamlEcpConfig,
) : AbstractPhaseInterceptor<SoapMessage>(Phase.PRE_PROTOCOL) {
	private val ecpTokenProv: SamlEcpTokenProvider = SamlEcpTokenProvider(config)
	private val tokenHeaderName: QName = QName.valueOf(config.tokenElement())

	@Throws(Fault::class)
	override fun handleMessage(m: SoapMessage) {
		try {
			val myHeader = SoapTokenAuthHeader()
			myHeader.token = ecpTokenProv.token
			val header = Header(tokenHeaderName, myHeader, JAXBDataBinding(SoapTokenAuthHeader::class.java))
			m.getHeaders().add(header)
		} catch (ex: JAXBException) {
			log.error(ex) { "Failed to create JAXB Binding." }
			throw Fault(ex)
		}
	}
}
