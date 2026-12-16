/****************************************************************************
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
object PresCodes {
	private const val PFX = "http://uri.etsi.org/19512"

	const val NO_PERMISSION = PFX + "/error/noPermission"
	const val INT_ERROR = PFX + "/error/internalError"
	const val SERVICE_UNAVAIL = PFX + "/error/externalServiceUnavailable"
	const val PARAM_ERROR = PFX + "/error/parameterError"
	const val NO_SPACE_LEFT = PFX + "/error/noSpaceError"
	const val LOW_SPACE = PFX + "/warning/lowSpace"
	const val NOT_SUPPORTED = PFX + "/error/notSupported"
	const val UNKNOWN_PO_FORMAT = PFX + "/error/unknownPOFormat"
	const val PO_FORMAT_ERROR = PFX + "/error/POFormatError"
	const val EXISTING_POID = PFX + "/error/existingAOID"
	const val TRANSFER_ERROR = PFX + "/error/transferError"
	const val UNKNOWN_DELTA_POC_TYPE = PFX + "/error/unknownDeltaPOCType"
	const val INT_ERROR_DELTA_POC = PFX + "/error/DeltaPOCInternalProblem"
	const val UNKNOWN_POID = PFX + "/error/unknownPOID"
	const val UNKNOWN_VERSION = PFX + "/error/unknownVersionID"
	const val PARTLY_SUCCESSFUL = PFX + "/warning/requestOnlyPartlySuccessful"
}
