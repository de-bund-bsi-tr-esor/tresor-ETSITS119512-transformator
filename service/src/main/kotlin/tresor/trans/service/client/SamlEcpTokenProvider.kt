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
import jakarta.ws.rs.ProcessingException
import jakarta.ws.rs.WebApplicationException
import tresor.trans.service.client.ClientConfig.SamlEcpConfig
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.Base64

private val log = KotlinLogging.logger { }

/**
 *
 * @author Tobias Wich
 */
class SamlEcpTokenProvider(
	private val config: SamlEcpConfig,
) {
	private var fetchedAt: Instant? = null
	private var tokenInt: String? = null
	val token: String
		get() {
			return synchronized(this) {
				// if we have no token or the validity is expired
				val oldToken = tokenInt
				val oldFetchedAt = fetchedAt
				if (oldToken == null || oldFetchedAt == null || oldFetchedAt.plus(config.tokenValidity()).isBefore(Instant.now())) {
					val t = this.newToken
					tokenInt = t
					fetchedAt = Instant.now()
					t
				} else {
					oldToken
				}
			}
		}

	private val newToken: String
		get() {
			log.info { "Retrieving new token from SAML IdP." }
			val c = HttpClient.newBuilder().build()

			try {
				val authnReq = performAuthnReq(c)
				val authnRes = performEcpAuth(c, authnReq)
				val newToken = performAcsReq(c, authnRes)

				return newToken
			} catch (ex: WebApplicationException) {
				log.error(ex) { "Failed to retrieve token from SAML IdP." }
				// TODO: explicit error handling
				throw ex
			} catch (ex: ProcessingException) {
				log.error(ex) { "Failed to retrieve token from SAML IdP." }
				throw ex
			}
		}

	@Throws(WebApplicationException::class, ProcessingException::class)
	private fun sendRequest(
		c: HttpClient,
		req: HttpRequest,
	): String {
		try {
			val resp = c.send(req, HttpResponse.BodyHandlers.ofString())
			if (resp.statusCode() !in 200..299) {
				throw WebApplicationException("Not ok status returned by SAML ECP server", resp.statusCode())
			} else {
				return resp.body()
			}
		} catch (ex: IOException) {
			throw ProcessingException("Failed to send request to SAML ECP server", ex)
		} catch (ex: InterruptedException) {
			throw ProcessingException("Interrupted while sending request to SAML ECP server", ex)
		}
	}

	@Throws(WebApplicationException::class, ProcessingException::class)
	private fun performAuthnReq(c: HttpClient): String {
		log.debug { "Requesting SAML AuthnRequest." }
		val req =
			HttpRequest
				.newBuilder(URI.create(config.authnUrl()))
				.GET()
				.header("Accept", "application/vnd.paos+xml")
				.build()
		return sendRequest(c, req)
	}

	@Throws(WebApplicationException::class, ProcessingException::class)
	private fun performEcpAuth(
		c: HttpClient,
		authnReq: String,
	): String {
		log.debug { "Requesting authentication at IdP." }
		// calculate authentication value
		val userPassword = config.user() + ":" + config.pass()
		val basicAuth = Base64.getEncoder().encodeToString(userPassword.toByteArray(StandardCharsets.UTF_8))

		val req =
			HttpRequest
				.newBuilder(URI.create(config.ecpUrl()))
				.header("Content-Type", "text/xml")
				.POST(HttpRequest.BodyPublishers.ofString(authnReq))
				.header("Accept", "text/xml")
				.header("Authorization", "Basic $basicAuth")
				.build()
		return sendRequest(c, req)
	}

	@Throws(WebApplicationException::class, ProcessingException::class)
	private fun performAcsReq(
		c: HttpClient,
		authnRes: String,
	): String {
		log.debug { "Requesting auth token at ACS url." }
		val req =
			HttpRequest
				.newBuilder(URI.create(config.acsUrl()))
				.header("Content-Type", "application/vnd.paos+xml")
				.POST(HttpRequest.BodyPublishers.ofString(authnRes))
				.header("Accept", "text/plain")
				.build()
		return sendRequest(c, req)
	}
}
