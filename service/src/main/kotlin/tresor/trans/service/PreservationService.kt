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

import de.bund.bsi.tr_esor.api._1.ArchiveDataRequest
import de.bund.bsi.tr_esor.api._1.ArchiveDataType
import de.bund.bsi.tr_esor.api._1.ArchiveDeletionRequest
import de.bund.bsi.tr_esor.api._1.ArchiveEvidenceRequest
import de.bund.bsi.tr_esor.api._1.ArchiveRetrievalRequest
import de.bund.bsi.tr_esor.api._1.ArchiveSubmissionRequest
import de.bund.bsi.tr_esor.api._1.ArchiveTraceRequest
import de.bund.bsi.tr_esor.api._1.ArchiveUpdateRequest
import de.bund.bsi.tr_esor.api._1.DataLocation
import de.bund.bsi.tr_esor.api._1.ReasonOfDeletion
import de.bund.bsi.tr_esor.api._1_3.S4
import de.bund.bsi.tr_esor.xaip.ObjectFactory
import io.github.oshai.kotlinlogging.KotlinLogging
import io.quarkiverse.cxf.annotation.CXFClient
import io.quarkus.runtime.configuration.ConfigurationException
import jakarta.annotation.PostConstruct
import jakarta.inject.Inject
import jakarta.jws.WebService
import jakarta.xml.bind.JAXBElement
import jakarta.xml.ws.soap.SOAPFaultException
import oasis.names.tc.dss._1_0.core.schema.Base64Data
import oasis.names.tc.dss._1_0.core.schema.Base64Signature
import oasis.names.tc.dss._1_0.core.schema.DocumentType
import oasis.names.tc.dss._1_0.core.schema.InlineXMLType
import oasis.names.tc.dss._1_0.core.schema.InputDocuments
import oasis.names.tc.dss._1_0.core.schema.SignatureObject
import oasis.names.tc.dss._1_0.core.schema.VerifyRequest
import oasis.names.tc.dss_x._1_0.profiles.verificationreport.schema_.VerificationReportType
import oasis.names.tc.saml._2_0.assertion.NameIDType
import org.apache.cxf.annotations.EndpointProperties
import org.apache.cxf.annotations.EndpointProperty
import org.etsi.uri._19512.v1_1.DeletePOType
import org.etsi.uri._19512.v1_1.POType
import org.etsi.uri._19512.v1_1.POType.XmlData
import org.etsi.uri._19512.v1_1.PreservePOResponseType
import org.etsi.uri._19512.v1_1.PreservePOType
import org.etsi.uri._19512.v1_1.ProfileType
import org.etsi.uri._19512.v1_1.ResponseType
import org.etsi.uri._19512.v1_1.RetrieveInfoResponseType
import org.etsi.uri._19512.v1_1.RetrieveInfoType
import org.etsi.uri._19512.v1_1.RetrievePOResponseType
import org.etsi.uri._19512.v1_1.RetrievePOType
import org.etsi.uri._19512.v1_1.RetrieveTraceResponseType
import org.etsi.uri._19512.v1_1.RetrieveTraceType
import org.etsi.uri._19512.v1_1.SearchResponseType
import org.etsi.uri._19512.v1_1.SearchType
import org.etsi.uri._19512.v1_1.StatusType
import org.etsi.uri._19512.v1_1.SubjectOfRetrievalType
import org.etsi.uri._19512.v1_1.TraceType
import org.etsi.uri._19512.v1_1.UpdatePOCResponseType
import org.etsi.uri._19512.v1_1.UpdatePOCType
import org.etsi.uri._19512.v1_1.ValidateEvidenceResponseType
import org.etsi.uri._19512.v1_1.ValidateEvidenceType
import org.etsi.uri._19512.v1_1_2_.Preservation
import org.oasis_open.docs.dss_x.ns.base.OptionalOutputsType
import org.oasis_open.docs.dss_x.ns.base.ResultType
import org.oasis_open.docs.dss_x.ns.base.ResultType.ResultMajor
import tresor.trans.service.client.S4ClientConfigurator
import tresor.trans.service.client.TresorTransClientConfigException
import tresor.trans.service.endpointConfig.AttachementDirectoryConfigValue
import tresor.trans.service.endpointConfig.AttachementMTOMEnabledValue
import tresor.trans.service.endpointConfig.AttachementMemoryThresholdConfigValue
import tresor.trans.service.endpointConfig.SchemaValidationConfigValue
import java.io.IOException

private val log = KotlinLogging.logger { }

/**
 *
 * @author Tobias Wich
 */
@WebService(
	serviceName = "Preservation",
	portName = "Preservation",
	targetNamespace = "http://uri.etsi.org/19512/v1.1.2#",
	endpointInterface = "org.etsi.uri._19512.v1_1_2_.Preservation",
)
@EndpointProperties(
	EndpointProperty(key = "schema-validation-enabled", beanClass = SchemaValidationConfigValue::class),
	EndpointProperty(key = "attachment-directory", beanClass = AttachementDirectoryConfigValue::class),
	EndpointProperty(key = "attachment-memory-threshold", beanClass = AttachementMemoryThresholdConfigValue::class),
	EndpointProperty(key = "mtom-enabled", beanClass = AttachementMTOMEnabledValue::class),
)
class PreservationService : Preservation {
	@Inject
	@CXFClient("s4Client")
	lateinit var client: S4

	@Inject
	lateinit var clientConfigurator: S4ClientConfigurator

	@PostConstruct
	@Throws(TresorTransClientConfigException::class)
	fun configureClient() {
		clientConfigurator.configure(client)
	}

	@PostConstruct
	@Throws(ConfigurationException::class)
	fun assureProfileConfigured() {
		try {
			profileSupplier.getProfile()
		} catch (e: Exception) {
			throw ConfigurationException("Profile could not be loaded. Stopping.")
		}
	}

	@Inject
	lateinit var utils: PresUtils

	@Inject
	lateinit var profileSupplier: ProfileSupplier

	override fun retrieveInfo(req: RetrieveInfoType): RetrieveInfoResponseType {
		log.debug { "RetrieveInfo called." }

		var res = RetrieveInfoResponseType()
		res.setResult(
			ResultType()
				.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS),
		)
		res.setRequestID(req.getRequestID())

		val profiles = arrayListOf<ProfileType>()

		val reqStatus = req.getStatus() ?: StatusType.ACTIVE
		if (reqStatus == StatusType.INACTIVE || reqStatus == StatusType.ALL) {
			// nothing to add currently
		}
		if (reqStatus == StatusType.ACTIVE || reqStatus == StatusType.ALL) {
			profiles.add(profileSupplier.getProfile())
		}

		// filter for requested
		if (req.getProfile() != null) {
			profiles.retainAll { p -> p.getProfileIdentifier() == req.getProfile().trim() }
		}
		// if none left
		if (profiles.isEmpty()) {
			res = RetrieveInfoResponseType()
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.NOT_SUPPORTED),
			)
			res.setRequestID(req.getRequestID())
		}
		res.getProfile().addAll(profiles)

		log.debug { "RetrieveInfo finished." }
		return res
	}

	override fun preservePO(req: PreservePOType): PreservePOResponseType {
		log.debug { "PreservePO called." }
		val res = PreservePOResponseType()
		res.setResult(
			ResultType()
				.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS),
		)
		res.setRequestID(req.getRequestID())

		try {
			// check profile
			if (req.getProfile() != null && req.getProfile() != profileSupplier.profileIdentifier) {
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
						.withResultMinor(PresCodes.NOT_SUPPORTED),
				)
				res.setRequestID(req.getRequestID())
				return res
			}

			// exactly one PO
			val po = utils.assertOnePo(req.getPO(), res)
			utils.assertAdmissiblePreserveFormat(po, res)

			val archReq = ArchiveSubmissionRequest()
			archReq.setRequestID(req.getRequestID())

			if (utils.isXaip(po)) {
				val xaip = utils.assertXaipPresent(po, res)
				archReq.setXAIP(xaip)
			} else {
				if (utils.isXmlXadesOrDigestList(po, res)) {
					// convert XML to binary
					utils.convertXmlToBinary(po, res)
				}

				utils.assertBinaryPresent(po, res)

				val poFormatId = po.getFormatId()
				val s4FormatId = utils.mapFormat512ToS4(poFormatId)
				val s4MimeType = po.mimeType ?: utils.getDefaultMimeType(poFormatId)

				val adt = ArchiveDataType()
				adt.setType(po.getFormatId())
				adt.setArchiveDataID(s4FormatId)
				adt.setMimeType(s4MimeType)
				adt.setArchiveDataID(po.getID())

				adt.setValue(po.getBinaryData().getValue())
				archReq.getArchiveData().add(adt)
			}

			// process optional inputs
			if (req.getOptionalInputs() != null) {
				val oin = req.getOptionalInputs()
				val others = oin.getOther()
				val tresorOptIn =
					oasis.names.tc.dss._1_0.core.schema
						.AnyType()

				// convert to admissible options
				for (next in others) {
					val newOptIn = utils.convertPreservePoOptIn(next, res)
					tresorOptIn.getAny().add(newOptIn)
				}

				// add only if there are input options
				if (!tresorOptIn.getAny().isEmpty()) {
					archReq.setOptionalInputs(tresorOptIn)
				}
			}

			try {
				log.debug { "Sending ArchiveSubmissionRequest to S4." }
				val archRes = client.archiveSubmission(archReq)
				log.debug { "ArchiveSubmissionResponse received from S4." }

				utils.assertClientResultOk(archRes, res)

				// convert response back
				res.setPOID(archRes.getAOID())

				// process optional outputs
				if (archRes.getOptionalOutputs() != null) {
					val tresorOptOut = archRes.getOptionalOutputs()
					val optOut = OptionalOutputsType()

					for (next in tresorOptOut.getAny()) {
						val converted = utils.convertPreservePoOutput(next, res)
						converted?.let { v -> optOut.getOther().add(v) }
					}

					// add only if there are outputoptions
					if (!optOut.getOther().isEmpty()) {
						res.setOptionalOutputs(optOut)
					}
				}
			} catch (ex: SOAPFaultException) {
				log.error(ex) { "Failed to invoked remote service." }
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
						.withResultMinor(PresCodes.INT_ERROR),
				)
			}

			return res
		} catch (ex: InputAssertionFailed) {
			log.warn { "Assertion about input data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about input data failed." }
			// res has been updated by the assert statement
			return res
		} catch (ex: OutputAssertionFailed) {
			log.warn { "Assertion about output data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about output data failed." }
			// res has been updated by the assert statement
			return res
		} finally {
			log.debug { "PreservePO finished." }
		}
	}

	override fun updatePOC(req: UpdatePOCType): UpdatePOCResponseType {
		log.debug { "UpdatePOC called." }
		val res = UpdatePOCResponseType()
		res.setResult(
			ResultType()
				.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS),
		)
		res.setRequestID(req.getRequestID())

		try {
			val aoid = utils.assertPoid(req.getPOID(), res)

			// get dxaip
			val po = utils.assertOneDeltaPOC(req.getDeltaPOC(), res)
			utils.assertAdmissibleDeltaFormat(po, res)
			val dxaip = utils.assertDXaipPresent(po, res)

			// check that poid matches dxaip
			utils.assertAoidMatches(dxaip, aoid, res)

			val archReq = ArchiveUpdateRequest()
			archReq.setRequestID(req.getRequestID())
			archReq.setDXAIP(dxaip)

			// process optional inputs
			if (req.getOptionalInputs() != null) {
				val oin = req.getOptionalInputs()
				val others = oin.getOther()
				val tresorOptIn =
					oasis.names.tc.dss._1_0.core.schema
						.AnyType()

				// convert to admissable options
				for (next in others) {
					val newOptIn = utils.convertUpdatePocOptIn(next, res)
					tresorOptIn.getAny().add(newOptIn)
				}

				// add only if there are inputoptions
				if (!tresorOptIn.getAny().isEmpty()) {
					archReq.setOptionalInputs(tresorOptIn)
				}
			}

			try {
				log.debug { "Sending ArchiveUpdateRequest to S4." }
				val archRes = client.archiveUpdate(archReq)
				log.debug { "ArchiveUpdateResponse received from S4." }

				utils.assertClientResultOk(archRes, res)

				// convert response back
				res.setVersionID(archRes.getVersionID())

				// process optional outputs
				if (archRes.getOptionalOutputs() != null) {
					val tresorOptOut = archRes.getOptionalOutputs()
					val optOut = OptionalOutputsType()

					for (next in tresorOptOut.getAny()) {
						val converted = utils.convertPreservePoOutput(next, res)
						converted?.let { v -> optOut.getOther().add(v) }
					}

					// add only if there are outputoptions
					if (!optOut.getOther().isEmpty()) {
						res.setOptionalOutputs(optOut)
					}
				}
			} catch (ex: SOAPFaultException) {
				log.error(ex) { "Failed to invoked remote service." }
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
						.withResultMinor(PresCodes.INT_ERROR),
				)
			}

			return res
		} catch (ex: InputAssertionFailed) {
			log.warn { "Assertion about input data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about input data failed." }
			// res has been updated by the assert statement
			return res
		} catch (ex: OutputAssertionFailed) {
			log.warn { "Assertion about output data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about output data failed." }
			// res has been updated by the assert statement
			return res
		} finally {
			log.debug { "UpdatePOC finished." }
		}
	}

	override fun validateEvidence(req: ValidateEvidenceType): ValidateEvidenceResponseType {
		log.debug { "ValidateEvidence called." }
		val res = ValidateEvidenceResponseType()
		res.setResult(
			ResultType()
				.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS),
		)
		res.setRequestID(req.getRequestID())

		try {
			val archReq = VerifyRequest()
			archReq.setRequestID(req.getRequestID())

			// exactly one PO
			val po = utils.assertOnePo(req.getPO(), res)
			utils.assertAdmissibleValidateFormat(po, res)

			// convert po
			val inputDocs = InputDocuments()
			val inputDoc = DocumentType()
			inputDocs.getDocumentOrTransformedDataOrDocumentHash().add(inputDoc)
			archReq.setInputDocuments(inputDocs)

			if (utils.isXaip(po)) {
				val xaip = utils.assertXaipPresent(po, res)
				val xaipOf = ObjectFactory()
				val inXml = InlineXMLType()
				inXml.setAny(xaipOf.createXAIP(xaip))
				inputDoc.setInlineXML(inXml)
			} else {
				if (utils.isXmlXadesOrDigestList(po, res)) {
					// convert XML to binary
					utils.convertXmlToBinary(po, res)
				}

				val binary = utils.assertBinaryPresent(po, res)
				val inBin = Base64Data()
				val poFormatId = po.getFormatId()
				val s4MimeType = po.mimeType ?: utils.getDefaultMimeType(poFormatId)

				inBin.setValue(binary.getInputStream().readAllBytes())
				s4MimeType?.let { value -> inBin.setMimeType(value) }
				inputDoc.setBase64Data(inBin)
			}

			// convert evidence
			if (req.getEvidence() != null) {
				val evidence = req.getEvidence()
				val formatID = utils.assertAdmissibleFormat(evidence, res)
				evidence.setFormatId(formatID)

				val sigObj = SignatureObject()
				archReq.setSignatureObject(sigObj)

				if (utils.isErs(evidence)) {
					if (utils.isBinaryErs(evidence)) {
						val ersBin = utils.assertBinaryPresent(evidence, res)
						sigObj.setOther(
							utils.convertEvidenceRecord(
								ersBin,
								res,
								evidence.getPOID(),
								evidence.getVersionID(),
							),
						)
					} else {
						val ersXml = utils.assertXmlErsPresent(evidence, res)
						sigObj.setOther(
							utils.convertEvidenceRecord(
								ersXml.getValue(),
								res,
								evidence.getPOID(),
								evidence.getVersionID(),
							),
						)
					}
				} else {
					val ersBin = utils.assertBinaryPresent(evidence, res)
					sigObj.setBase64Signature(
						Base64Signature()
							.withType(TypeConstants.CADES_ERS)
							.withValue(ersBin.getInputStream().readAllBytes()),
					)
				}
			}

			// process optional inputs
			if (req.getOptionalInputs() != null) {
				val oin = req.getOptionalInputs()
				val others = oin.getOther()
				val tresorOptIn =
					oasis.names.tc.dss._1_0.core.schema
						.AnyType()

				// convert to admissable options
				for (next in others) {
					val newOptIn = utils.convertValidateEvidence(next, res)
					tresorOptIn.getAny().add(newOptIn)
				}

				// add only if there are inputoptions
				if (!tresorOptIn.getAny().isEmpty()) {
					archReq.setOptionalInputs(tresorOptIn)
				}
			}

			try {
				log.debug { "Sending VerifyRequest to S4." }
				val archRes = client.verify(archReq)
				log.debug { "VerifyResponse received from S4." }

				utils.assertClientResultVerifyOk(archRes, res)

				// process optional outputs
				if (archRes.getOptionalOutputs() != null) {
					val tresorOptOut = archRes.getOptionalOutputs()

					for (next in tresorOptOut.getAny()) {
						val converted = utils.convertValidateEvidenceOutput(next, res)

						// at this point we know this is an evidence report
						if (utils.isVerificationReport(next)) {
							val report = next as JAXBElement<VerificationReportType>
							utils
								.getProofOfExistence(report.getValue())
								?.let { value -> res.setProofOfExistence(value) }
						}

						converted?.let { value -> res.setValidationReport(value) }
					}
				}
			} catch (ex: SOAPFaultException) {
				log.error(ex) { "Failed to invoked remote service." }
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
						.withResultMinor(PresCodes.INT_ERROR),
				)
			}

			return res
		} catch (ex: IOException) {
			log.error(ex) { "Failed to copy input object." }
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.INT_ERROR),
			)
			return res
		} catch (ex: InputAssertionFailed) {
			log.warn { "Assertion about input data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about input data failed." }
			// res has been updated by the assert statement
			return res
		} catch (ex: OutputAssertionFailed) {
			log.warn { "Assertion about output data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about output data failed." }
			// res has been updated by the assert statement
			return res
		} finally {
			log.debug { "ValidateEvidence finished." }
		}
	}

	override fun deletePO(req: DeletePOType): ResponseType {
		log.debug { "DeletePO called." }
		val res = ResponseType()
		res.setResult(
			ResultType()
				.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS),
		)
		res.setRequestID(req.getRequestID())

		try {
			val aoid = utils.assertPoid(req.getPOID(), res)
			utils.assertDeletionMode(req.getMode(), res)
			val claimedRequestor: String? = req.getClaimedRequestorName()
			val reason: String? = req.getReason()

			utils.assertNoOptionalInputs(req.getOptionalInputs(), res)

			try {
				val archReq = ArchiveDeletionRequest()
				archReq.setRequestID(req.getRequestID())
				archReq.setAOID(aoid)
				if (claimedRequestor != null || reason != null) {
					val optInReason = ReasonOfDeletion()
					claimedRequestor ?.let {
						optInReason.setRequestorName(NameIDType().withValue(it))
					}
					reason?.let { v -> optInReason.setRequestInfo(v) }
					// add to request
					archReq.setOptionalInputs(
						oasis.names.tc.dss._1_0.core.schema
							.AnyType()
							.withAny(optInReason),
					)
				}

				// call service
				log.debug { "Sending ArchiveDeletionRequest to S4." }
				val archRes = client.archiveDeletion(archReq)
				log.debug { "ArchiveDeletionResponse received from S4." }

				utils.assertClientResultDeletionOk(archRes, res)
				utils.assertNoOptionalOutputs(archRes.getOptionalOutputs(), res)
			} catch (ex: SOAPFaultException) {
				log.error(ex) { "Failed to invoked remote service." }
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
						.withResultMinor(PresCodes.INT_ERROR),
				)
			}

			return res
		} catch (ex: InputAssertionFailed) {
			log.warn { "Assertion about input data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about input data failed." }
			// res has been updated by the assert statement
			return res
		} catch (ex: OutputAssertionFailed) {
			log.warn { "Assertion about output data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about output data failed." }
			// res has been updated by the assert statement
			return res
		} finally {
			log.debug { "DeletePO finished." }
		}
	}

	override fun retrievePO(req: RetrievePOType): RetrievePOResponseType {
		log.debug { "RetrievePO called." }
		val res = RetrievePOResponseType()
		res.setResult(
			ResultType()
				.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS),
		)
		res.setRequestID(req.getRequestID())

		try {
			val aoid = utils.assertPoid(req.getPOID(), res)
			val versionId = req.getVersionID()
			val subOfRetrieval = utils.assertSubjectOfRetrievalPoRetrieve(req.getSubjectOfRetrieval(), res)
			val poFormat = req.getPOFormat()
			val evidenceFormat = req.getEvidenceFormat()

			// process optional inputs
			if (req.getOptionalInputs() != null && !req.getOptionalInputs().getOther().isEmpty()) {
				val msg = "Unsupported optional input given."
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
						.withResultMinor(PresCodes.NOT_SUPPORTED)
						.withResultMessage(utils.makeMsg(msg)),
				)
				throw InputAssertionFailed(msg)
			}

			try {
				// determine what to do next
				when (subOfRetrieval) {
					SubjectOfRetrievalType.PO, SubjectOfRetrievalType.P_OWITH_EMBEDDED_EVIDENCE -> {
						processRetrievePoData(
							aoid,
							versionId,
							subOfRetrieval,
							poFormat,
							evidenceFormat,
							res,
						)
					}

					SubjectOfRetrievalType.EVIDENCE -> {
						processRetrievePoEvidence(aoid, versionId, evidenceFormat, res)
					}

					else -> {
						throw IllegalStateException("The system reached an invalid state.")
					}
				}
			} catch (ex: SOAPFaultException) {
				log.error(ex) { "Failed to invoked remote service." }
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
						.withResultMinor(PresCodes.INT_ERROR),
				)
			}

			return res
		} catch (ex: InputAssertionFailed) {
			log.warn { "Assertion about input data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about input data failed." }
			// res has been updated by the assert statement
			return res
		} catch (ex: OutputAssertionFailed) {
			log.warn { "Assertion about output data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about output data failed." }
			// res has been updated by the assert statement
			return res
		} finally {
			log.debug { "RetrievePO finished." }
		}
	}

	@Throws(InputAssertionFailed::class, OutputAssertionFailed::class)
	private fun processRetrievePoData(
		aoid: String,
		versionId: List<String>,
		retType: SubjectOfRetrievalType,
		poFormat: String?,
		evidenceFormat: String?,
		res: RetrievePOResponseType,
	) {
		var poFormat = poFormat
		var evidenceFormat = evidenceFormat
		val archReq = ArchiveRetrievalRequest()
		archReq.setRequestID(res.getRequestID())
		archReq.setAOID(aoid)
		archReq.getVersionID().addAll(versionId)

		val optIn =
			oasis.names.tc.dss._1_0.core.schema
				.AnyType()
		archReq.setOptionalInputs(optIn)

		// POFormat optional input
		poFormat = utils.assertAdmissibleFormat(poFormat, res)
		val poFormOpt =
			org.etsi.uri._19512.v1_1
				.ObjectFactory()
				.createPOFormat(poFormat)
		optIn.getAny().add(poFormOpt)

		// enbedded evidence optional input
		if (retType == SubjectOfRetrievalType.P_OWITH_EMBEDDED_EVIDENCE) {
			evidenceFormat = utils.assertRetrieveEvidenceFormat(evidenceFormat, res)
			val s4EvFormat = utils.convertToS4EvidenceFormat(evidenceFormat)
			val incErs =
				de.bund.bsi.tr_esor.api._1
					.ObjectFactory()
					.createIncludeERS(s4EvFormat)
			optIn.getAny().add(incErs)
			archReq.setOptionalInputs(optIn)
		}

		utils.filterDefaults(archReq)

		// call service
		log.debug { "Sending ArchiveRetrievalRequest to S4." }
		val archRes = client.archiveRetrieval(archReq)
		log.debug { "ArchiveRetrievalResponse received from S4." }

		utils.assertClientResultOk(archRes, res)

		// convert response back
		if (archRes.getXAIP() != null) {
			val po =
				POType()
					.withFormatId(poFormat)
					.withMimeType("application/xml")
					.withXmlData(
						XmlData()
							.withAny(ObjectFactory().createXAIP(archRes.getXAIP())),
					)
			utils.assertReturnedXaipPresent(po, res)
			res.getPO().add(po)
		}

		// process optional outputs
		if (archRes.getOptionalOutputs() != null) {
			val tresorOptOut = archRes.getOptionalOutputs()
			val optOut = OptionalOutputsType()

			for (next in tresorOptOut.getAny()) {
				val converted = utils.convertRetrievePoOutput(next, res)
				converted?.let { v -> res.getPO().add(v) }
			}
		}

		if (res.getPO().isEmpty()) {
			val msg = "No archive returned from S4."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS)
					.withResultMinor(PresCodes.PARTLY_SUCCESSFUL)
					.withResultMessage(utils.makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		}
	}

	@Throws(InputAssertionFailed::class, OutputAssertionFailed::class)
	private fun processRetrievePoEvidence(
		aoid: String,
		versionId: List<String>,
		evidenceFormat: String?,
		res: RetrievePOResponseType,
	) {
		val archReq = ArchiveEvidenceRequest()
		archReq.setRequestID(res.getRequestID())
		archReq.setAOID(aoid)
		archReq.getVersionID().addAll(versionId)

		val optIn =
			oasis.names.tc.dss._1_0.core.schema
				.AnyType()
		archReq.setOptionalInputs(optIn)

		val defaultedEvidenceFormat = utils.assertRetrieveEvidenceFormat(evidenceFormat, res)
		val s4EvFormat = utils.convertToS4EvidenceFormat(defaultedEvidenceFormat)
		val ersFormat =
			de.bund.bsi.tr_esor.api._1
				.ObjectFactory()
				.createERSFormat(s4EvFormat)
		optIn.getAny().add(ersFormat)

		utils.filterDefaults(archReq)

		// call service
		log.debug { "Sending ArchiveRetrievalRequest to S4." }
		val archRes = client.archiveEvidence(archReq)
		log.debug { "ArchiveRetrievalResponse received from S4." }

		utils.assertClientResultOk(archRes, res)

		// no optionaloutputs allowed
		utils.assertNoOptionalOutputs(archRes.getOptionalOutputs(), res)

		// convert response back
		val pos =
			archRes
				.getEvidenceRecord()
				.map { e ->
					POType()
						.withFormatId(defaultedEvidenceFormat)
						.withXmlData(
							XmlData()
								.withAny(ObjectFactory().createEvidenceRecord(e)),
						)
				}
		res.getPO().addAll(pos)

		if (res.getPO().isEmpty()) {
			val msg = "No evidence returned from S4."
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
					.withResultMinor(PresCodes.PARTLY_SUCCESSFUL)
					.withResultMessage(utils.makeMsg(msg)),
			)
			throw OutputAssertionFailed(msg)
		}
	}

	override fun retrieveTrace(req: RetrieveTraceType): RetrieveTraceResponseType {
		log.debug { "RetrieveTrace called." }
		val res = RetrieveTraceResponseType()
		res.setResult(
			ResultType()
				.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS),
		)
		res.setRequestID(req.getRequestID())

		if (!profileSupplier.isTraceSupported) {
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.NOT_SUPPORTED),
			)
			res.setRequestID(req.getRequestID())
			return res
		}

		try {
			utils.assertNoOptionalInputs(req.getOptionalInputs(), res)

			try {
				val atr = ArchiveTraceRequest()
				atr.setAOID(req.getPOID())
				atr.setRequestID(req.getRequestID())
				val s4resp = client.archiveTrace(atr)

				utils.assertClientResultOk(s4resp, res)

				res.setTrace(s4resp.getTrace())
			} catch (ex: SOAPFaultException) {
				log.error(ex) { "Failed to invoked remote service." }
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
						.withResultMinor(PresCodes.INT_ERROR),
				)
			}
		} catch (ex: InputAssertionFailed) {
			log.warn { "Assertion about input data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about input data failed." }
			// res has been updated by the assert statement
			return res
		} catch (ex: OutputAssertionFailed) {
			log.warn { "Assertion about output data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about output data failed." }
			// res has been updated by the assert statement
			// assure empty trace in if error happens due to schema compliance.
			res.setTrace(TraceType())
			return res
		}

		return res
	}

	override fun search(req: SearchType): SearchResponseType {
		log.debug { "Search called." }
		val res = SearchResponseType()
		res.setResult(
			ResultType()
				.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_SUCCESS),
		)
		res.setRequestID(req.getRequestID())

		if (!profileSupplier.isSearchSupported) {
			res.setResult(
				ResultType()
					.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_REQUESTER_ERROR)
					.withResultMinor(PresCodes.NOT_SUPPORTED),
			)
			res.setRequestID(req.getRequestID())
			return res
		}

		try {
			utils.assertNoOptionalInputs(req.getOptionalInputs(), res)

			val filterObj = utils.assertAndConvertFilter(req, res)

			val archReq = ArchiveDataRequest()
			archReq.setRequestID(req.getRequestID())
			archReq.setAOID(filterObj.aoid)

			val dl = DataLocation()
			val xPathQuery =
				de.bund.bsi.tr_esor.api._1
					.ObjectFactory()
					.createXPathFilter(filterObj.xPath)
			dl.setType("http://www.w3.org/TR/2007/REC-xpath20-20070123/")
			dl.getAny().add(xPathQuery)
			archReq.getDataLocation().add(dl)

			try {
				log.debug { "Sending ArchiveDataRequest to S4." }
				val archRes = client.archiveData(archReq)
				log.debug { "ArchiveSubmissionResponse received from S4." }

				utils.assertNoOptionalOutputs(archRes.getOptionalOutputs(), res)
				utils.assertClientResultOk(archRes, res)
				utils.assertXaipDataPresent(archRes, res)

				val optOut = OptionalOutputsType()
				for (x in archRes.getXAIPData()) {
					val xaipDataAny = utils.convertXAIPData(x, res)
					optOut.getOther().add(xaipDataAny)
				}
				if (!optOut.getOther().isEmpty()) {
					res.setOptionalOutputs(optOut)
				}
			} catch (ex: SOAPFaultException) {
				log.error(ex) { "Failed to invoked remote service." }
				res.setResult(
					ResultType()
						.withResultMajor(ResultMajor.URN_OASIS_NAMES_TC_DSS_1_0_RESULTMAJOR_RESPONDER_ERROR)
						.withResultMinor(PresCodes.INT_ERROR),
				)
			}

			return res
		} catch (ex: InputAssertionFailed) {
			log.warn { "Assertion about input data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about input data failed." }
			// res has been updated by the assert statement
			return res
		} catch (ex: OutputAssertionFailed) {
			log.warn { "Assertion about output data failed: ${ex.message}" }
			log.debug(ex) { "Assertion about output data failed." }
			// res has been updated by the assert statement
			return res
		} finally {
			log.debug { "Search finished." }
		}
	}
}
