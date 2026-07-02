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

import de.bund.bsi.tr_esor.api._1.ArchiveDataResponse
import de.bund.bsi.tr_esor.api._1.ArchiveEvidenceResponse
import de.bund.bsi.tr_esor.api._1.ArchiveRetrievalResponse
import de.bund.bsi.tr_esor.api._1.ArchiveSubmissionResponse
import de.bund.bsi.tr_esor.api._1.ArchiveTraceResponse
import de.bund.bsi.tr_esor.api._1.ArchiveUpdateResponse
import de.bund.bsi.tr_esor.api._1.ImportEvidenceType
import de.bund.bsi.tr_esor.api._1.ObjectFactory
import de.bund.bsi.tr_esor.api._1.RequestType
import de.bund.bsi.tr_esor.api._1.RetrieveInfoResponse
import de.bund.bsi.tr_esor.api._1.XAIPDataType
import de.bund.bsi.tr_esor.xaip.BinaryDataType
import de.bund.bsi.tr_esor.xaip.DXAIPType
import de.bund.bsi.tr_esor.xaip.XAIPType
import ietf.params.xml.ns.ers.EvidenceRecordType
import io.github.oshai.kotlinlogging.KotlinLogging
import jakarta.activation.DataHandler
import jakarta.enterprise.context.ApplicationScoped
import jakarta.inject.Inject
import jakarta.json.bind.JsonbBuilder
import jakarta.json.bind.JsonbException
import jakarta.xml.bind.JAXBContext
import jakarta.xml.bind.JAXBElement
import jakarta.xml.bind.JAXBException
import jakarta.xml.bind.UnmarshalException
import oasis.names.tc.dss._1_0.core.schema.ResponseBaseType
import oasis.names.tc.dss._1_0.core.schema.TstInfo
import oasis.names.tc.dss_x._1_0.profiles.verificationreport.schema_.ArchiveTimeStampValidityType
import oasis.names.tc.dss_x._1_0.profiles.verificationreport.schema_.EvidenceRecordValidityType
import oasis.names.tc.dss_x._1_0.profiles.verificationreport.schema_.ReturnVerificationReport
import oasis.names.tc.dss_x._1_0.profiles.verificationreport.schema_.TimeStampValidityType
import oasis.names.tc.dss_x._1_0.profiles.verificationreport.schema_.TstContentType
import oasis.names.tc.dss_x._1_0.profiles.verificationreport.schema_.VerificationReportType
import org.etsi.uri._19512.v1_1.DeletionModeType
import org.etsi.uri._19512.v1_1.EvidenceType
import org.etsi.uri._19512.v1_1.POType
import org.etsi.uri._19512.v1_1.POType.XmlData
import org.etsi.uri._19512.v1_1.ResponseType
import org.etsi.uri._19512.v1_1.SearchResponseType
import org.etsi.uri._19512.v1_1.SearchType
import org.etsi.uri._19512.v1_1.SubjectOfRetrievalType
import org.oasis_open.docs.dss_x.ns.base.AnyType
import org.oasis_open.docs.dss_x.ns.base.InternationalStringType
import org.oasis_open.docs.dss_x.ns.base.OptionalInputsType
import org.oasis_open.docs.dss_x.ns.base.ResultType
import org.oasis_open.docs.dss_x.ns.base.ResultType.ResultMajor
import org.slf4j.Logger
import org.slf4j.LoggerFactory
import org.w3c.dom.Element
import tresor.trans.service.client.ClientConfig
import java.io.IOException
import java.time.OffsetDateTime
import java.util.Optional
import java.util.function.Predicate
import java.util.function.Supplier
import javax.xml.XMLConstants
import javax.xml.namespace.QName
import javax.xml.parsers.DocumentBuilderFactory
import javax.xml.parsers.ParserConfigurationException
import javax.xml.transform.TransformerConfigurationException
import javax.xml.transform.TransformerException
import javax.xml.transform.TransformerFactory
import javax.xml.transform.dom.DOMSource
import javax.xml.transform.stream.StreamResult
import javax.xml.validation.Schema
import javax.xml.validation.SchemaFactory
import kotlin.jvm.optionals.getOrNull

private val log = KotlinLogging.logger { }

/**
 *
 * @author Tobias Wich
 */
@ApplicationScoped
final class PresUtils {
	@Inject
	lateinit var clientConfig: ClientConfig

	val preservePoJaxbCtx: JAXBContext
	val trsesorDataSchema: Schema

	// minor mappings
	val tresorPresArchiveSubmissionMinorMapping: Map<String, String>
	val tresorPresArchiveUpdateMinorMapping: Map<String, String>
	val tresorPresArchiveRetrievalMinorMapping: Map<String, String>
	val tresorPresArchiveEvidenceMinorMapping: Map<String, String>
	val tresorPresArchiveDeletionMinorMapping: Map<String, String>
	val tresorPresArchiveDataMinorMapping: Map<String, String>
	val tresorPresVerifyMinorMapping: Map<String, String>
	val tresorPresRetrieveInfoMinorMapping: Map<String, String>
	val tresorPresRetrieveTraceMinorMapping: Map<String, String>

	// major of minor mapping
	// this can be used to change the preservation major result w.r.t. the minor result given by S4
	val tresorPresArchiveSubmissionMajorOfMinor: Map<String, ResultMajor> = emptyMap()
	val tresorPresArchiveUpdateMajorOfMinor: Map<String, ResultMajor> = emptyMap()
	val tresorPresArchiveRetrievalMajorOfMinor: Map<String, ResultMajor> = emptyMap()
	val tresorPresArchiveEvidenceMajorOfMinor: Map<String, ResultMajor> = emptyMap()
	val tresorPresArchiveDeletionMajorOfMinor: Map<String, ResultMajor> = emptyMap()
	val tresorPresArchiveDataMajorOfMinor: Map<String, ResultMajor> = emptyMap()
	val tresorPresVerifyMajorOfMinor: Map<String, ResultMajor> = emptyMap()
	val tresorPresRetrieveInfoMajorOfMinor: Map<String, ResultMajor>
	val tresorPresRetrieveTraceMajorOfMinor: Map<String, ResultMajor>

	init {
		preservePoJaxbCtx =
			JAXBContext.newInstance(
				ObjectFactory::class.java,
				org.etsi.uri._19512.v1_1.ObjectFactory::class.java,
				ReturnVerificationReport::class.java,
			)

		val schemaFac = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI)
		trsesorDataSchema = schemaFac.newSchema(javaClass.getResource("/wsdl/tr-esor-interfaces-v1.3.xsd"))

		tresorPresArchiveDataMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.UNKNOWN_LOCATION to PresCodes.PARAM_ERROR,
				TresorCodes.UNKNOWN_AOID to PresCodes.PARAM_ERROR,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
			)

		tresorPresArchiveDeletionMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.MISSING_REASON_OF_DELETION to PresCodes.PARAM_ERROR,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
				TresorCodes.UNKNOWN_AOID to PresCodes.UNKNOWN_POID,
			)

		// ArchiveSubmission mapping
		tresorPresArchiveSubmissionMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.NO_SPACE_LEFT to PresCodes.NO_SPACE_LEFT,
				TresorCodes.LOW_SPACE to PresCodes.LOW_SPACE,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
				TresorCodes.UNKNOWN_ARCHIVE_DATA_TYPE to PresCodes.UNKNOWN_PO_FORMAT,
				TresorCodes.XAIP_NOK to PresCodes.PO_FORMAT_ERROR,
				TresorCodes.XAIP_NOK_EXPIRED to PresCodes.PO_FORMAT_ERROR,
				TresorCodes.XAIP_NOK_SUBMTIME to PresCodes.PO_FORMAT_ERROR,
				TresorCodes.XAIP_NOK_SIG to PresCodes.PO_FORMAT_ERROR,
				TresorCodes.XAIP_NOK_ER to PresCodes.PO_FORMAT_ERROR,
				TresorCodes.EXISTING_AOID to PresCodes.EXISTING_POID,
			)

		// ArchiveSubmission mapping
		tresorPresArchiveUpdateMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
				TresorCodes.NO_SPACE_LEFT to PresCodes.NO_SPACE_LEFT,
				TresorCodes.DXAIP_NOK_AOID to PresCodes.UNKNOWN_POID,
				TresorCodes.EXISTING_PACKAGE_WARN to PresCodes.INT_ERROR_DELTA_POC,
				TresorCodes.DXAIP_NOK to PresCodes.INT_ERROR_DELTA_POC,
				TresorCodes.DXAIP_NOK_EXPIRED to PresCodes.INT_ERROR_DELTA_POC,
				TresorCodes.DXAIP_NOK_SUBMTIME to PresCodes.INT_ERROR_DELTA_POC,
				TresorCodes.DXAIP_NOK_SIG to PresCodes.INT_ERROR_DELTA_POC,
				TresorCodes.XAIP_NOK_ER to PresCodes.PO_FORMAT_ERROR,
				TresorCodes.DXAIP_NOK_ID to PresCodes.INT_ERROR_DELTA_POC,
				TresorCodes.DXAIP_NOK_VERSION to PresCodes.INT_ERROR_DELTA_POC,
				TresorCodes.LOW_SPACE to PresCodes.LOW_SPACE,
			)

		// ArchiveRetrieval mapping
		tresorPresArchiveRetrievalMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
				TresorCodes.UNKNOWN_PO_FORMAT to PresCodes.UNKNOWN_PO_FORMAT,
				TresorCodes.UNKNOWN_AOID to PresCodes.UNKNOWN_POID,
				TresorCodes.UNKNOWN_VERSION to PresCodes.UNKNOWN_VERSION,
				TresorCodes.PARTLY_SUCCESSFUL to PresCodes.PARTLY_SUCCESSFUL,
			)

		// ArchiveEvidence mapping
		tresorPresArchiveEvidenceMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
				TresorCodes.UNKNOWN_AOID to PresCodes.UNKNOWN_POID,
				TresorCodes.UNKNOWN_VERSION to PresCodes.UNKNOWN_VERSION,
				TresorCodes.PARTLY_SUCCESSFUL to PresCodes.PARTLY_SUCCESSFUL,
			)

		// Verify mapping
		tresorPresVerifyMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.MISSING_REASON_OF_DELETION to PresCodes.PARAM_ERROR,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
			)

		// RetrieveInfo mapping
		tresorPresRetrieveInfoMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
			)

		tresorPresRetrieveInfoMajorOfMinor =
			mapOf(
				TresorCodes.PARAM_ERROR to ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR,
				TresorCodes.NOT_SUPPORTED to ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR,
			)

		// RetrieveTrace mapping
		tresorPresRetrieveTraceMinorMapping =
			mapOf(
				TresorCodes.NO_PERMISSION to PresCodes.NO_PERMISSION,
				TresorCodes.INT_ERROR to PresCodes.INT_ERROR,
				TresorCodes.PARAM_ERROR to PresCodes.PARAM_ERROR,
				TresorCodes.NOT_SUPPORTED to PresCodes.NOT_SUPPORTED,
				TresorCodes.UNKNOWN_AOID to PresCodes.UNKNOWN_POID,
			)

		tresorPresRetrieveTraceMajorOfMinor =
			mapOf(
				TresorCodes.PARAM_ERROR to ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR,
				TresorCodes.NOT_SUPPORTED to ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR,
				TresorCodes.UNKNOWN_AOID to ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR,
			)
	}

	@Throws(InputAssertionFailed::class)
	fun assertPoid(
		poid: String?,
		res: ResponseType,
	): String =
		Optional
			.ofNullable<String>(poid)
			.orElseThrow<InputAssertionFailed?>(
				Supplier {
					val msg = "No POID present."
					res.setResult(
						ResultType()
							.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
							.withResultMinor(PresCodes.PARAM_ERROR)
							.withResultMessage(makeMsg(msg)),
					)
					InputAssertionFailed(msg)
				},
			)

	@Throws(InputAssertionFailed::class)
	fun assertOnePo(
		pos: List<POType>,
		res: ResponseType,
	): POType {
		if (pos.size != 1) {
			val msg = "Not exactly one PO requested."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		} else {
			return pos[0]
		}
	}

	@Throws(InputAssertionFailed::class)
	fun assertOneDeltaPOC(
		pos: List<POType>,
		res: ResponseType,
	): POType {
		if (pos.size != 1) {
			val msg = "Not exactly one DeltaPOC requested."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.NOT_SUPPORTED)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		} else {
			return pos[0]
		}
	}

	internal class UnknownFormatMinorCode private constructor(
		val value: String,
	) {
		companion object {
			fun from(v: String): UnknownFormatMinorCode = UnknownFormatMinorCode(v)
		}
	}

	private fun getFormatIdOrDefault(
		formatId: String?,
		def: String?,
	): String? = formatId ?: def

	@Throws(InputAssertionFailed::class)
	fun assertAdmissiblePreserveFormat(
		po: POType,
		res: ResponseType,
	) {
		assertAdmissibleFormatInt(
			po.getFormatId(),
			res,
			setOf(
				TypeConstants.XAIP_TYPE,
				TypeConstants.LXAIP_TYPE,
				TypeConstants.ASIC_TYPE,
				TypeConstants.CADES_TYPE,
				TypeConstants.XADES_TYPE,
				TypeConstants.PADES_TYPE,
				TypeConstants.ASICE_TYPE,
				TypeConstants.ASICS_TYPE,
				TypeConstants.DIGESTLIST_TYPE,
			),
			UnknownFormatMinorCode.from(PresCodes.UNKNOWN_PO_FORMAT),
		)
	}

	@Throws(InputAssertionFailed::class)
	fun assertAdmissibleValidateFormat(
		po: POType,
		res: ResponseType,
	) {
		assertAdmissibleFormatInt(
			po.getFormatId(),
			res,
			setOf(
				TypeConstants.XAIP_TYPE,
				TypeConstants.LXAIP_TYPE,
				TypeConstants.ASIC_TYPE,
				TypeConstants.CADES_TYPE,
				TypeConstants.XADES_TYPE,
				TypeConstants.PADES_TYPE,
				TypeConstants.ASICE_TYPE,
				TypeConstants.ASICS_TYPE,
				TypeConstants.DIGESTLIST_TYPE,
			),
			UnknownFormatMinorCode.from(PresCodes.UNKNOWN_PO_FORMAT),
		)
	}

	@Throws(InputAssertionFailed::class)
	fun assertAdmissibleFormat(
		po: POType,
		res: ResponseType,
	): String {
		val fId = assertAdmissibleFormat(po.getFormatId(), res)
		po.setFormatId(fId)
		return fId
	}

	@Throws(InputAssertionFailed::class)
	fun assertAdmissibleFormat(
		formatId: String?,
		res: ResponseType,
	): String {
		val fId = getFormatIdOrDefault(formatId, TypeConstants.XAIP_TYPE)
		val fIdChecked =
			assertAdmissibleFormatInt(
				fId,
				res,
				setOf(TypeConstants.XAIP_TYPE, TypeConstants.LXAIP_TYPE, TypeConstants.ASIC_TYPE),
				UnknownFormatMinorCode.from(PresCodes.UNKNOWN_PO_FORMAT),
			)
		return fIdChecked
	}

	@Throws(InputAssertionFailed::class)
	fun assertAdmissibleFormat(
		po: EvidenceType,
		res: ResponseType,
	): String {
		val evidenceFormat = po.getFormatId()
		val fId = getFormatIdOrDefault(evidenceFormat, TypeConstants.ERS_RFC_4998)
		val fIdChecked =
			assertAdmissibleFormatInt(
				fId,
				res,
				setOf(TypeConstants.ERS_RFC_4998, TypeConstants.ERS_RFC_6283, TypeConstants.CADES_ERS),
				UnknownFormatMinorCode.from(PresCodes.UNKNOWN_PO_FORMAT),
			)
		return fIdChecked
	}

	@Throws(InputAssertionFailed::class)
	fun assertRetrieveEvidenceFormat(
		evidenceFormat: String?,
		res: ResponseType,
	): String {
		val fId = getFormatIdOrDefault(evidenceFormat, TypeConstants.ERS_RFC_4998)
		val fIdChecked =
			assertAdmissibleFormatInt(
				fId,
				res,
				setOf(TypeConstants.ERS_RFC_4998, TypeConstants.ERS_RFC_6283),
				UnknownFormatMinorCode.from(PresCodes.UNKNOWN_PO_FORMAT),
			)
		return fIdChecked
	}

	@Throws(InputAssertionFailed::class)
	fun assertAdmissibleDeltaFormat(
		po: POType,
		res: ResponseType,
	): String {
		val fId = getFormatIdOrDefault(po.getFormatId(), null)
		val fIdChecked =
			assertAdmissibleFormatInt(
				fId,
				res,
				setOf(TypeConstants.DXAIP_TYPE, TypeConstants.DLXAIP_TYPE),
				UnknownFormatMinorCode.from(PresCodes.UNKNOWN_DELTA_POC_TYPE),
			)
		return fIdChecked
	}

	@Throws(InputAssertionFailed::class)
	private fun assertAdmissibleFormatInt(
		formatId: String?,
		res: ResponseType,
		allowedTypes: Set<String>,
		unknownFormatMinorCode: UnknownFormatMinorCode,
	): String {
		try {
			return Optional
				.ofNullable(formatId)
				.filter { allowedTypes.contains(it) }
				.orElseThrow(
					Supplier {
						val msg = String.format("Format (%s) is not one of the allowed types.", formatId)
						res.setResult(
							ResultType()
								.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
								.withResultMinor(unknownFormatMinorCode.value)
								.withResultMessage(makeMsg(msg)),
						)
						InputAssertionFailed(msg)
					},
				)
		} catch (ex: NullPointerException) {
			val msg = "Format is not defined."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	fun convertToS4EvidenceFormat(etsiEvidenceFormat: String): String =
		when (etsiEvidenceFormat) {
			TypeConstants.ERS_RFC_4998 -> TypeConstants.S4_ERS_RFC_4998
			TypeConstants.ERS_RFC_6283 -> TypeConstants.S4_ERS_RFC_6283
			else -> etsiEvidenceFormat
		}

	fun isVerificationReport(o: Any?): Boolean =
		isWrappedType(
			o,
			VerificationReportType::class.java,
			QName("urn:oasis:names:tc:dss-x:1.0:profiles:verificationreport:schema#", "VerificationReport"),
		)

	fun isXaip(po: POType): Boolean = isFormatIdType(po, TypeConstants.XAIP_TYPE, TypeConstants.LXAIP_TYPE)

	fun isDXaip(po: POType): Boolean = isFormatIdType(po, TypeConstants.DXAIP_TYPE, TypeConstants.DLXAIP_TYPE)

	fun isAsic(po: POType): Boolean = isFormatIdType(po, TypeConstants.ASIC_TYPE)

	fun isErs(po: POType): Boolean = isFormatIdType(po, TypeConstants.ERS_RFC_4998, TypeConstants.ERS_RFC_6283)

	fun isBinaryErs(po: POType): Boolean = isFormatIdType(po, TypeConstants.ERS_RFC_4998)

	fun isXmlErs(po: POType): Boolean = isFormatIdType(po, TypeConstants.ERS_RFC_6283)

	private fun isFormatIdType(
		po: POType,
		vararg formats: String,
	): Boolean = po.formatId in formats

	@Throws(InputAssertionFailed::class)
	fun assertXaipPresent(
		po: POType,
		res: ResponseType,
	): XAIPType =
		assertSpecificTypePresentInt(
			po,
			res,
			XAIPType::class.java,
			ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR,
		)

	@Throws(InputAssertionFailed::class)
	fun assertDXaipPresent(
		po: POType,
		res: ResponseType,
	): DXAIPType =
		assertSpecificTypePresentInt(
			po,
			res,
			DXAIPType::class.java,
			ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR,
		)

	@Throws(OutputAssertionFailed::class)
	fun assertReturnedXaipPresent(
		po: POType,
		res: ResponseType,
	): XAIPType {
		try {
			return assertSpecificTypePresentInt(
				po,
				res,
				XAIPType::class.java,
				ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR,
			)
		} catch (ex: InputAssertionFailed) {
			throw OutputAssertionFailed(ex.message, ex.cause)
		}
	}

	// 	public JAXBElement<EvidenceRecordType> assertEvidenceRecordPresent(EvidenceType po, ResponseType res) throws InputAssertionFailed {
	// 		return assertSpecificWrappedTypePresentInt(po, res, EvidenceRecordType.class, ResultType.ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR);
	// 	}
	@Throws(InputAssertionFailed::class)
	private fun <T> assertSpecificTypePresentInt(
		po: POType,
		res: ResponseType,
		targetClass: Class<T>,
		majorError: ResultMajor,
	): T = assertSpecificWrappedTypePresentInt(po, res, targetClass, majorError).getValue()

	@Throws(InputAssertionFailed::class)
	private fun <T> assertSpecificWrappedTypePresentInt(
		po: POType,
		res: ResponseType,
		targetClass: Class<T>,
		majorError: ResultMajor,
	): JAXBElement<T> {
		val targetObj =
			po.getXmlData()?.any ?: run {
				val msg = String.format("No %s data object present.", targetClass.getName())
				res.setResult(
					ResultType()
						.withResultMajor(majorError)
						.withResultMinor(PresCodes.PARAM_ERROR)
						.withResultMessage(makeMsg(msg)),
				)
				throw InputAssertionFailed(msg)
			}

		if (targetObj is JAXBElement<*> && targetObj.getDeclaredType().isAssignableFrom(targetClass)) {
			val jbxaip = targetObj as JAXBElement<T>
			return jbxaip
		} else {
			val msg =
				String.format(
					"Data type is not a %s (actual: %s).",
					targetClass.getName(),
					targetObj.javaClass.getName(),
				)
			res.setResult(
				ResultType()
					.withResultMajor(majorError)
					.withResultMinor(PresCodes.PO_FORMAT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	@Throws(InputAssertionFailed::class)
	fun assertXmlPresent(
		po: POType,
		res: ResponseType,
	): Any =
		po.getXmlData()?.any ?: run {
			val msg = "No XML data object present."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}

	@Throws(InputAssertionFailed::class)
	fun assertBinaryPresent(
		po: POType,
		res: ResponseType,
	): DataHandler =
		po.binaryData?.value ?: run {
			val msg = "No binary data object present."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}

	@Throws(InputAssertionFailed::class)
	fun assertXmlErsPresent(
		po: POType,
		res: ResponseType,
	): JAXBElement<EvidenceRecordType> =
		assertSpecificWrappedTypePresentInt(
			po,
			res,
			EvidenceRecordType::class.java,
			ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR,
		)

	fun makeMsg(
		msg: String,
		lang: String = "en",
	): InternationalStringType =
		InternationalStringType()
			.withLang(lang)
			.withValue(msg)

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultOk(
		clientRes: RetrieveInfoResponse,
		presRes: ResponseType,
	) {
		assertClientResultOkInt(
			clientRes,
			presRes,
			tresorPresRetrieveInfoMinorMapping,
			tresorPresRetrieveInfoMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultOk(
		clientRes: ArchiveTraceResponse,
		presRes: ResponseType,
	) {
		assertClientResultOkInt(
			clientRes,
			presRes,
			tresorPresRetrieveTraceMinorMapping,
			tresorPresRetrieveTraceMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultOk(
		clientRes: ArchiveSubmissionResponse,
		presRes: ResponseType,
	) {
		assertClientResultOkInt(
			clientRes,
			presRes,
			tresorPresArchiveSubmissionMinorMapping,
			tresorPresArchiveSubmissionMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultOk(
		clientRes: ArchiveUpdateResponse,
		presRes: ResponseType,
	) {
		assertClientResultOkInt(
			clientRes,
			presRes,
			tresorPresArchiveUpdateMinorMapping,
			tresorPresArchiveUpdateMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultOk(
		clientRes: ArchiveRetrievalResponse,
		presRes: ResponseType,
	) {
		assertClientResultOkInt(
			clientRes,
			presRes,
			tresorPresArchiveRetrievalMinorMapping,
			tresorPresArchiveRetrievalMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultOk(
		clientRes: ArchiveEvidenceResponse,
		presRes: ResponseType,
	) {
		assertClientResultOkInt(
			clientRes,
			presRes,
			tresorPresArchiveEvidenceMinorMapping,
			tresorPresArchiveEvidenceMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultDeletionOk(
		clientRes: de.bund.bsi.tr_esor.api._1.ResponseType,
		presRes: ResponseType,
	) {
		assertClientResultOkInt(
			clientRes,
			presRes,
			tresorPresArchiveDeletionMinorMapping,
			tresorPresArchiveDeletionMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultVerifyOk(
		clientRes: ResponseBaseType,
		presRes: ResponseType,
	) {
		assertClientResultOkInt(
			clientRes,
			presRes,
			tresorPresVerifyMinorMapping,
			tresorPresVerifyMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	fun assertClientResultOk(
		archRes: ArchiveDataResponse,
		res: SearchResponseType,
	) {
		assertClientResultOkInt(
			archRes,
			res,
			tresorPresArchiveDataMinorMapping,
			tresorPresArchiveDataMajorOfMinor,
		)
	}

	@Throws(OutputAssertionFailed::class)
	private fun assertClientResultOkInt(
		clientRes: ResponseBaseType,
		presRes: ResponseType,
		minorCodeMap: Map<String, String>,
		majorOfMinor: Map<String, ResultMajor>,
	) {
		val result =
			Optional
				.of(clientRes.getResult())
				.filter { r -> r.getResultMajor() != null }
				.orElseThrow {
					val msg = "No proper result received from TR-ESOR system."
					presRes.setResult(
						ResultType()
							.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
							.withResultMinor(PresCodes.INT_ERROR)
							.withResultMessage(makeMsg(msg)),
					)
					OutputAssertionFailed(msg)
				}

		if (result.getResultMajor() in setOf(TresorCodes.OK, TresorCodes.WARN)) {
			if (TresorCodes.WARN == result.getResultMajor()) {
				var resultMajor = ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS

				if (result.getResultMinor().contains(TresorCodes.EXISTING_PACKAGE_WARN)) {
					resultMajor = ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR
				}

				presRes.setResult(
					ResultType()
						.withResultMajor(resultMajor)
						.withResultMinor(convertTresorMinor(result.getResultMinor(), minorCodeMap, true))
						.withResultMessage(convertMessage(result.getResultMessage())),
				)
			}
		} else if (TresorCodes.ERROR == result.getResultMajor()) {
			val resultMajor =
				getMajorOfMinorOrDefault(
					majorOfMinor,
					result.getResultMinor(),
					ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR,
				)
			presRes.setResult(
				ResultType()
					.withResultMajor(resultMajor)
					.withResultMinor(convertTresorMinor(result.getResultMinor(), minorCodeMap, false))
					.withResultMessage(convertMessage(result.getResultMessage())),
			)
			throw OutputAssertionFailed(result.resultMessage?.value ?: "Error received from TR-ESOR system.")
		} else {
			val msg = "No known resultmajor received from TR-ESOR system."
			presRes.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		}
	}

	private fun getMajorOfMinorOrDefault(
		map: Map<String, ResultMajor>,
		minor: String?,
		defMajor: ResultMajor,
	): ResultMajor = minor?.let { map[it] } ?: defMajor

	private fun convertTresorMinor(
		resultMinor: String?,
		codeMap: Map<String, String>,
		nullAllowed: Boolean,
	): String? =
		resultMinor?.let { code -> codeMap.getOrDefault(code, PresCodes.INT_ERROR) }
			?: if (nullAllowed) null else TresorCodes.INT_ERROR

	private fun convertMessage(
		resultMessage: oasis.names.tc.dss._1_0.core.schema.InternationalStringType?,
	): InternationalStringType? =
		resultMessage ?.let { v ->
			InternationalStringType()
				.withLang(v.getLang())
				.withValue(v.getValue())
		}

	@Throws(InputAssertionFailed::class)
	fun convertPreservePoOptIn(
		psOptIn: AnyType,
		res: ResponseType,
	): Any =
		getObjectIfTypeIsOneOf(
			psOptIn,
			res,
			listOf(
				Predicate { o ->
					isWrappedType(
						o,
						String::class.java,
						QName(TypeConstants.TRESOR_API_NS, "AOID"),
					)
				},
				Predicate { o ->
					isWrappedType(
						o,
						ImportEvidenceType::class.java,
						QName(TypeConstants.TRESOR_API_NS, "ImportEvidence"),
					)
				},
				Predicate { o -> o is ReturnVerificationReport },
			),
		)

	@Throws(InputAssertionFailed::class)
	fun convertValidateEvidence(
		psOptIn: AnyType,
		res: ResponseType,
	): Any =
		getObjectIfTypeIsOneOf(
			psOptIn,
			res,
			listOf(
				Predicate { o ->
					isWrappedType(
						o,
						String::class.java,
						QName(TypeConstants.TRESOR_API_NS, "VerifyUnderSignaturePolicy "),
					)
				},
				Predicate { o -> o is ReturnVerificationReport },
			),
		)

	@Throws(InputAssertionFailed::class)
	fun convertUpdatePocOptIn(
		psOptIn: AnyType,
		res: ResponseType,
	): Any =
		getObjectIfTypeIsOneOf(
			psOptIn,
			res,
			listOf(
				Predicate { o ->
					isWrappedType(
						o,
						ImportEvidenceType::class.java,
						QName(TypeConstants.TRESOR_API_NS, "ImportEvidence"),
					)
				},
				Predicate { o -> o is ReturnVerificationReport },
			),
		)

	/**
	 *
	 * @param optIn
	 * @param res
	 * @param typeChecks
	 * @return unmarshalled object if its type matches one of the given typeChecks
	 * @throws InputAssertionFailed if type does match none - additional res is altered by setting corresponding error
	 */
	@Throws(InputAssertionFailed::class)
	private fun getObjectIfTypeIsOneOf(
		optIn: AnyType,
		res: ResponseType,
		typeChecks: List<Predicate<Any>>,
	): Any {
		val binObj =
			optIn.value ?: run {
				val msg = "No binary data object present in optional input."
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
						.withResultMinor(PresCodes.PARAM_ERROR)
						.withResultMessage(makeMsg(msg)),
				)
				throw InputAssertionFailed(msg)
			}

		try {
			val resultObj = preservePoJaxbCtx.createUnmarshaller().unmarshal(binObj.getInputStream())
			val matches =
				typeChecks
					.reduce { a: Predicate<Any>, b: Predicate<Any> -> a.or(b) }
					.test(resultObj)
			if (!matches) {
				// unsupported object
				val msg = "Unsupported optional input given."
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
						.withResultMinor(PresCodes.NOT_SUPPORTED)
						.withResultMessage(makeMsg(msg)),
				)
				throw InputAssertionFailed(msg)
			}

			return resultObj
		} catch (ex: UnmarshalException) {
			val msg = "Failed to unmarshal optional input."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.NOT_SUPPORTED)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		} catch (ex: IOException) {
			val msg = "Failed to process optional input."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		} catch (ex: JAXBException) {
			val msg = "Failed to process optional input."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	private fun isWrappedType(
		o: Any?,
		type: Class<*>,
		elemName: QName,
	): Boolean {
		if (o is JAXBElement<*>) {
			val typeMatches = type.isAssignableFrom(o.getDeclaredType())
			val nameMatches = elemName == o.getName()
			return typeMatches && nameMatches
		}

		return false
	}

	@Throws(InputAssertionFailed::class)
	fun convertEvidenceRecord(
		evRec: DataHandler,
		res: ResponseType,
		aoid: String?,
		vID: String?,
	): oasis.names.tc.dss._1_0.core.schema.AnyType {
		try {
			val er =
				de.bund.bsi.tr_esor.xaip
					.EvidenceRecordType()
			val readER = evRec.getInputStream().readAllBytes()
			er.setAsn1EvidenceRecord(readER)
			er.setAOID(aoid)
			er.setVersionID(vID)
			return oasis.names.tc.dss._1_0.core.schema
				.AnyType()
				.withAny(
					de.bund.bsi.tr_esor.xaip
						.ObjectFactory()
						.createEvidenceRecord(er),
				)
		} catch (ex: IOException) {
			val msg = "Failed to read binary ERS."
			log.error(ex) { msg }
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	@Throws(InputAssertionFailed::class)
	fun convertEvidenceRecord(
		evRec: EvidenceRecordType?,
		res: ResponseType?,
		aoid: String?,
		vID: String?,
	): oasis.names.tc.dss._1_0.core.schema.AnyType {
		val er =
			de.bund.bsi.tr_esor.xaip
				.EvidenceRecordType()
				.withXmlEvidenceRecord(evRec)
		return oasis.names.tc.dss._1_0.core.schema
			.AnyType()
			.withAny(
				de.bund.bsi.tr_esor.xaip
					.ObjectFactory()
					.createEvidenceRecord(er),
			)
	}

	@Throws(OutputAssertionFailed::class)
	fun convertPreservePoOutput(
		tresorOptOut: Any?,
		res: ResponseType,
	): AnyType? {
		try {
			if (isWrappedType(
					tresorOptOut,
					VerificationReportType::class.java,
					QName("urn:oasis:names:tc:dss-x:1.0:profiles:verificationreport:schema#", "VerificationReport"),
				)
			) {
				val ds = TempFileDataSource(null)
				preservePoJaxbCtx.createMarshaller().marshal(tresorOptOut, ds.getOutputStream())
				ds.lock()
				return AnyType().withValue(DataHandler(ds))
			} else {
				log.warn { "Ignoring unsupported optional output from S4 service." }
				return null
			}
		} catch (ex: UnmarshalException) {
			val msg = "Failed to marshal optional output."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		} catch (ex: IOException) {
			val msg = "Failed to process optional output."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		} catch (ex: JAXBException) {
			val msg = "Failed to process optional output."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		}
	}

	@Throws(OutputAssertionFailed::class)
	fun convertValidateEvidenceOutput(
		tresorOptOut: Any?,
		res: ResponseType,
	): POType? {
		if (isVerificationReport(tresorOptOut)) {
			val po =
				POType()
					.withXmlData(
						XmlData().withAny(tresorOptOut),
					)
			return po
		} else {
			log.warn { "Ignoring unsupported optional output from S4 service." }
			return null
		}
	}

	@Throws(OutputAssertionFailed::class)
	fun convertRetrievePoOutput(
		tresorOptOut: Any?,
		res: ResponseType?,
	): POType? {
		if (isWrappedType(tresorOptOut, POType::class.java, QName(TypeConstants.ETSI_512_API_NS, "PO"))) {
			val poElem = tresorOptOut as JAXBElement<POType>
			return poElem.value
		} else {
			log.warn { "Ignoring unsupported optional output from S4 service." }
			return null
		}
	}

	// TODO: rewrite without java stream and optional
	fun getProofOfExistence(report: VerificationReportType): OffsetDateTime? =
		report
			.getIndividualReport()
			.stream()
			.flatMap { ir ->
				ir
					.getDetails()
					.getAny()
					.stream()
					.filter { o: Any? ->
						isWrappedType(
							o,
							EvidenceRecordValidityType::class.java,
							QName(TypeConstants.TRESOR_VR_NS, "EvidenceRecordReport"),
						)
					}.map<EvidenceRecordValidityType?> { o: Any? ->
						(o as JAXBElement<EvidenceRecordValidityType?>).getValue()
					}.flatMap { erVal: EvidenceRecordValidityType? ->
						Optional
							.ofNullable<EvidenceRecordValidityType.ArchiveTimeStampSequence?>(
								erVal!!.getArchiveTimeStampSequence(),
							).stream()
							.flatMap { o: EvidenceRecordValidityType.ArchiveTimeStampSequence? ->
								o!!.getArchiveTimeStampChain().stream()
							}.flatMap { ac: EvidenceRecordValidityType.ArchiveTimeStampSequence.ArchiveTimeStampChain? ->
								ac!!
									.getArchiveTimeStamp()
									.stream()
									.flatMap { at: ArchiveTimeStampValidityType? ->
										Optional
											.ofNullable<TimeStampValidityType?>(at!!.getTimeStamp())
											.flatMap { o: TimeStampValidityType? ->
												Optional.ofNullable<TstContentType?>(
													o!!.getTimeStampContent(),
												)
											}.flatMap { o: TstContentType? ->
												Optional.ofNullable<TstInfo?>(
													o!!.getTstInfo(),
												)
											}.flatMap { o: TstInfo? ->
												Optional.ofNullable<OffsetDateTime?>(
													o!!.getCreationTime(),
												)
											}.stream()
									}
							}
					}
			}.sorted()
			.findFirst()
			.getOrNull()

	@Throws(InputAssertionFailed::class)
	fun assertAoidMatches(
		dxaip: DXAIPType,
		aoid: String?,
		res: ResponseType,
	) {
		val xaipAoid =
			dxaip.packageHeader?.aoid ?: run {
				val msg = "No AOID present in XAIP."
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
						.withResultMinor(PresCodes.PARAM_ERROR)
						.withResultMessage(makeMsg(msg)),
				)
				throw InputAssertionFailed(msg)
			}

		if (xaipAoid != aoid) {
			val msg = "Given AOID and AOID in XAIP differ."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR_DELTA_POC)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	@Throws(InputAssertionFailed::class)
	fun assertSubjectOfRetrievalPoRetrieve(
		sr: SubjectOfRetrievalType?,
		res: ResponseType,
	): SubjectOfRetrievalType {
		val sr = sr ?: SubjectOfRetrievalType.P_OWITH_EMBEDDED_EVIDENCE

		when (sr) {
			SubjectOfRetrievalType.P_OWITH_DETACHED_EVIDENCE -> {
				val msg = "Unsupported SubjectOfRetrieval received."
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
						.withResultMinor(PresCodes.NOT_SUPPORTED)
						.withResultMessage(makeMsg(msg)),
				)
				throw InputAssertionFailed(msg)
			}

			else -> {
				return sr
			}
		}
	}

	@Throws(OutputAssertionFailed::class)
	fun assertNoOptionalOutputs(
		optionalOutputs: oasis.names.tc.dss._1_0.core.schema.AnyType?,
		res: ResponseType,
	) {
		val vals = optionalOutputs?.any ?: emptyList()

		if (!vals.isEmpty()) {
			val msg = "Optional output values present where none are allowed."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.NOT_SUPPORTED)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		}
	}

	@Throws(InputAssertionFailed::class)
	fun assertNoOptionalInputs(
		optIn: OptionalInputsType?,
		res: ResponseType,
	) {
		val vals = optIn?.other ?: emptyList()

		if (!vals.isEmpty()) {
			val msg = "Optional input values present where none are allowed."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.NOT_SUPPORTED)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	@Throws(InputAssertionFailed::class)
	fun assertDeletionMode(
		mode: DeletionModeType?,
		res: ResponseType,
	) {
		val mode = mode ?: DeletionModeType.SUB_D_OS_AND_EVIDENCE

		if (mode != DeletionModeType.SUB_D_OS_AND_EVIDENCE) {
			val msg = "Invalid DeletionMode received."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.NOT_SUPPORTED)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	@Throws(InputAssertionFailed::class)
	fun buildBinaryElement(
		mimeType: String?,
		binValue: DataHandler,
		res: ResponseType,
	): JAXBElement<BinaryDataType> {
		val binData = BinaryDataType()
		mimeType?.let { binData.setMimeType(it) }
		binData.setValue(binValue)
		return de.bund.bsi.tr_esor.xaip
			.ObjectFactory()
			.createBinaryData(binData)
	}

	@Throws(InputAssertionFailed::class)
	fun assertAndConvertFilter(
		req: SearchType,
		res: ResponseType,
	): SearchFilter {
		val filter =
			req.filter ?: run {
				val msg = "Filter element missing"
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
						.withResultMinor(PresCodes.PARAM_ERROR)
						.withResultMessage(makeMsg(msg)),
				)
				throw InputAssertionFailed(msg)
			}

		val jb = JsonbBuilder.create()
		try {
			return jb.fromJson(filter, SearchFilter::class.java)
		} catch (ex: JsonbException) {
			val msg = "Filter object not valid"
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	@Throws(OutputAssertionFailed::class)
	fun convertXAIPData(
		xaipData: XAIPDataType,
		res: ResponseType,
	): AnyType {
		try {
			val ds = TempFileDataSource(null)
			val xaipDataObj = ObjectFactory().createXAIPData(xaipData)
			val m = preservePoJaxbCtx.createMarshaller()

			val isSchemaCheck =
				clientConfig
					.schemaValidation()
					.getOrNull()
					?.let {
						it.lowercase() in setOf("both", "in", "response")
					} ?: false
			if (isSchemaCheck) {
				m.schema = trsesorDataSchema
			}

			// There is a bug in JAXB, which prevents the marshalling directly into the stream (namespaces get confused)
			// once this gets fixed, the statement after the block can be used instead of the detour over the DOM
			run {
				val dbf = DocumentBuilderFactory.newInstance()
				dbf.isNamespaceAware = true
				val db = dbf.newDocumentBuilder()
				val doc = db.newDocument()
				m.marshal(xaipDataObj, doc)

				// Use a Transformer for output
				val tFactory = TransformerFactory.newInstance()
				val transformer = tFactory.newTransformer()

				val source = DOMSource(doc)
				val result = StreamResult(ds.getOutputStream())
				transformer.transform(source, result)
			}

			// m.marshal(xaipDataObj, ds.getOutputStream());
			ds.lock()
			return AnyType().withValue(DataHandler(ds))
		} catch (ex: IOException) {
			val msg = "Failed to convert XPath object into DOM element."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		} catch (ex: JAXBException) {
			val msg = "Failed to convert XPath object into DOM element."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		} catch (ex: TransformerException) {
			val msg = "Failed to convert XPath object into DOM element."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		} catch (ex: ParserConfigurationException) {
			val msg = "Failed to convert XPath object into DOM element."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		}
	}

	@Throws(InputAssertionFailed::class)
	fun assertXaipDataPresent(
		archRes: ArchiveDataResponse,
		res: SearchResponseType,
	) {
		if (archRes.getXAIPData().isEmpty()) {
			val msg = "Failed to convert XPath object into DOM element."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}

	fun filterDefaults(archReq: RequestType) {
		archReq
			.getOptionalInputs()
			.getAny()
			.removeIf { el ->
				if (isWrappedType(el, String::class.java, QName(TypeConstants.ETSI_512_API_NS, "POFormat")) &&
					(el as JAXBElement<String>).getValue() == TypeConstants.XAIP_TYPE
				) {
					true
				} else if (isWrappedType(el, String::class.java, QName(TypeConstants.TRESOR_API_NS, "ERSFormat")) &&
					(el as JAXBElement<String>).getValue() == TypeConstants.S4_ERS_RFC_4998
				) {
					true
				} else {
					false
				}
			}
	}

	fun mapFormat512ToS4(formatId: String): String =
		when (formatId) {
			TypeConstants.CADES_TYPE,
			TypeConstants.XADES_TYPE,
			TypeConstants.PADES_TYPE,
			TypeConstants.ASICE_TYPE,
			TypeConstants.ASICS_TYPE,
			TypeConstants.DIGESTLIST_TYPE,
			-> TypeConstants.BINARYDATA_TYPE

			else -> formatId
		}

	fun getDefaultMimeType(formatId: String): String? =
		when (formatId) {
			TypeConstants.CADES_TYPE -> "application/cms"
			TypeConstants.XADES_TYPE -> "application/xml"
			TypeConstants.PADES_TYPE -> "application/pdf"
			TypeConstants.ASICE_TYPE -> "application/vnd.etsi.asic-e+zip"
			TypeConstants.ASICS_TYPE -> "application/vnd.etsi.asic-s+zip"
			TypeConstants.DIGESTLIST_TYPE -> "application/xml"
			else -> null
		}

	fun isXmlXadesOrDigestList(
		po: POType,
		res: ResponseType,
	): Boolean = po.getXmlData() != null && po.formatId in setOf(TypeConstants.XADES_TYPE, TypeConstants.DIGESTLIST_TYPE)

	@Throws(InputAssertionFailed::class)
	fun convertXmlToBinary(
		po: POType,
		res: ResponseType,
	) {
		if (!(po.getXmlData() != null && po.getXmlData().getAny() != null)) {
			val msg = "No XML data available in the PO."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.PARAM_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}

		try {
			val binData = POType.BinaryData()
			val xmlData = po.getXmlData().getAny()

			val tds = TempFileDataSource(null)

			if (xmlData is Element) {
				val tf = TransformerFactory.newInstance()
				tf.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true)
				val t = tf.newTransformer()

				val ds = DOMSource(xmlData)
				t.transform(ds, StreamResult(tds.getOutputStream()))
				tds.lock()
			} else {
				val marshaller = preservePoJaxbCtx.createMarshaller()
				marshaller.marshal(xmlData, tds.getOutputStream())
				tds.lock()
			}

			// var sourceStream = new ByteArrayInputStream(sinkStream.toByteArray());
			val dh = DataHandler(tds)
			binData.setValue(dh)

			// set binary and remove xml in exchange
			po.setBinaryData(binData)
			po.setXmlData(null)
		} catch (ex: IOException) {
			val msg = "Error while processing serialized XML data."
			log.error(ex) { msg }
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		} catch (ex: TransformerConfigurationException) {
			val msg = "Error creating the XML transformer."
			log.error(ex) { msg }
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		} catch (ex: JAXBException) {
			val msg = "Error while serializing XML data."
			log.error(ex) { msg }
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		} catch (ex: TransformerException) {
			val msg = "Error while serializing XML data."
			log.error(ex) { msg }
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR)
					.withResultMessage(makeMsg(msg)),
			)
			throw InputAssertionFailed(msg)
		}
	}
}
