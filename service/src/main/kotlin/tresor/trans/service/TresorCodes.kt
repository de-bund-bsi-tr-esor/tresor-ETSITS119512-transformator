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
object TresorCodes {
	private const val PFX = "http://www.bsi.bund.de/tr-esor/api/1.3/"

	private const val MAJOR = PFX + "resultmajor"
	private const val MINOR = PFX + "resultminor"

	const val OK = MAJOR + "#ok"
	const val ERROR = MAJOR + "#error"
	const val WARN = MAJOR + "#warning"

	const val NO_PERMISSION = MINOR + "/al/common#noPermission"
	const val INT_ERROR = MINOR + "/al/common#internalError"
	const val PARAM_ERROR = MINOR + "/al/common#parameterError"
	const val NO_SPACE_LEFT = MINOR + "/arl/noSpaceError"
	const val LOW_SPACE = MINOR + "/arl/lowSpaceWarning"
	const val NOT_SUPPORTED = MINOR + "/arl/notSupported"
	const val UNKNOWN_ARCHIVE_DATA_TYPE = MINOR + "/arl/unknownArchiveDataType"
	const val UNKNOWN_PO_FORMAT = MINOR + "/arl/unknownPOFormat"
	const val UNKNOWN_AOID = MINOR + "/arl/unknownAOID"
	const val UNKNOWN_VERSION = MINOR + "/arl/unknownVersionID"
	const val XAIP_NOK = MINOR + "/arl/XAIP_NOK"
	const val XAIP_NOK_EXPIRED = MINOR + "/arl/XAIP_NOK_EXPIRED"
	const val XAIP_NOK_SUBMTIME = MINOR + "/arl/XAIP_NOK_SUBMTIME"
	const val XAIP_NOK_SIG = MINOR + "/arl/XAIP_NOK_SIG"
	const val XAIP_NOK_ER = MINOR + "/arl/XAIP_NOK_ER"
	const val DXAIP_NOK = MINOR + "/arl/DXAIP_NOK"
	const val DXAIP_NOK_EXPIRED = MINOR + "/arl/DXAIP_NOK_EXPIRED"
	const val DXAIP_NOK_SUBMTIME = MINOR + "/arl/DXAIP_NOK_SUBMTIME"
	const val DXAIP_NOK_SIG = MINOR + "/arl/DXAIP_NOK_SIG"
	const val DXAIP_NOK_ID = MINOR + "/arl/DXAIP_NOK_ID"
	const val DXAIP_NOK_AOID = MINOR + "/arl/DXAIP_NOK_AOID"
	const val DXAIP_NOK_VERSION = MINOR + "/arl/DXAIP_NOK_Version"
	const val EXISTING_AOID = MINOR + "/arl/existingAOID"
	const val EXISTING_PACKAGE_WARN = MINOR + "/arl/existingPackageInfoWarning"
	const val PARTLY_SUCCESSFUL = MINOR + "/arl/requestOnlyPartlySuccessfulWarning"
	const val MISSING_REASON_OF_DELETION = MINOR + "/arl/missingReasonOfDeletion"
	const val UNKNOWN_LOCATION = MINOR + "/arl/unknownLocation"
}
