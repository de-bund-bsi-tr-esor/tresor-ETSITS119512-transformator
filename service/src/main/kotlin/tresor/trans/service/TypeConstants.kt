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

/**
 *
 * @author Tobias Wich
 */
object TypeConstants {
	const val ETSI_512_API_NS = "http://uri.etsi.org/19512/v1.1.2#"
	const val TRESOR_API_NS = "http://www.bsi.bund.de/tr-esor/api/1.3"
	const val TRESOR_VR_NS = "http://www.bsi.bund.de/tr-esor/vr/1.3"

	const val XAIP_TYPE = "http://www.bsi.bund.de/tr-esor/xaip/1.3"
	const val LXAIP_TYPE = "http://www.bsi.bund.de/tr-esor/lxaip/1.3"
	const val DXAIP_TYPE = "http://www.bsi.bund.de/tr-esor/dxaip/1.3"
	const val DLXAIP_TYPE = "http://www.bsi.bund.de/tr-esor/dlxaip/1.3"
	const val ASIC_TYPE = "http://uri.etsi.org/ades/ASiC/type/ASiC-ERS"
	const val CADES_TYPE = "http://uri.etsi.org/ades/CAdES"
	const val XADES_TYPE = "http://uri.etsi.org/ades/XAdES"
	const val PADES_TYPE = "http://uri.etsi.org/ades/PAdES"
	const val ASICE_TYPE = "http://uri.etsi.org/ades/ASiC/type/ASiC-E"
	const val ASICS_TYPE = "http://uri.etsi.org/ades/ASiC/type/ASiC-S"
	const val DIGESTLIST_TYPE = "http://uri.etsi.org/19512/format/DigestList"

	const val BINARYDATA_TYPE = "http://www.bsi.bund.de/tr-esor/api/1.3/type/binaryData"

	const val ERS_RFC_4998 = "urn:ietf:rfc:4998:EvidenceRecord"
	const val ERS_RFC_6283 = "urn:ietf:rfc:6283:EvidenceRecord"
	const val CADES_ERS = "http://uri.etsi.org/ades/CAdES/EvidenceRecord"

	const val S4_ERS_RFC_4998 = "urn:ietf:rfc:4998"
	const val S4_ERS_RFC_6283 = "urn:ietf:rfc:6283"

	val SUPPORTED_XPATH_QUERY = setOf("http://www.bsi.bund.de/tr-esor/api/1.3/query/xpath")
}
