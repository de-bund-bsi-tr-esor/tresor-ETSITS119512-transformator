/****************************************************************************
 * Copyright (c) 2021 Federal Office for Information Security (BSI), ecsec GmbH
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 ***************************************************************************/

package tresor.trans.service.client;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import jakarta.ws.rs.ProcessingException;
import jakarta.ws.rs.WebApplicationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;


/**
 *
 * @author Tobias Wich
 */
public class SamlEcpTokenProvider {

	private final Logger LOG = LoggerFactory.getLogger(SamlEcpTokenProvider.class);

	private ClientConfig.SamlEcpConfig config;

	private Instant fetchedAt;
	private String token;

	public SamlEcpTokenProvider(ClientConfig.SamlEcpConfig config) {
		this.config = config;
	}

	public String getToken() {
		synchronized (this) {
			// if we have no token or the validity is expired
			if (fetchedAt == null || fetchedAt.plus(config.tokenValidity()).isBefore(Instant.now())) {
				token = getNewToken();
				fetchedAt = Instant.now();
			}
		}

		return token;
	}

	private String getNewToken() {
		LOG.info("Retrieving new token from SAML IdP.");
		var c = HttpClient.newBuilder().build();

		try {
			var authnReq = performAuthnReq(c);
			var authnRes = performEcpAuth(c, authnReq);
			var newToken = performAcsReq(c, authnRes);

			return newToken;
		} catch (WebApplicationException | ProcessingException ex) {
			LOG.error("Failed to retrieve token from SAML IdP.", ex);
			// TODO: explicit error handling
			throw ex;
		}
	}

	private String sendRequest(HttpClient c, HttpRequest req) throws WebApplicationException, ProcessingException {
		try {
			var resp = c.send(req, HttpResponse.BodyHandlers.ofString());
			if (resp.statusCode() < 200 || resp.statusCode() > 299) {
				throw new WebApplicationException("Not ok status returned by SAML ECP server", resp.statusCode());
			} else {
				return resp.body();
			}
		} catch (IOException ex) {
			throw new ProcessingException("Failed to send request to SAML ECP server", ex);
		} catch (InterruptedException ex) {
			throw new ProcessingException("Interrupted while sending request to SAML ECP server", ex);
		}
	}

	private String performAuthnReq(HttpClient c) throws WebApplicationException, ProcessingException {
		LOG.debug("Requesting SAML AuthnRequest.");
		var req = HttpRequest.newBuilder(URI.create(config.authnUrl()))
			.GET()
			.header("Accept", "application/vnd.paos+xml")
			.build();
		return sendRequest(c, req);
	}

	private String performEcpAuth(HttpClient c, String authnReq) throws WebApplicationException, ProcessingException {
		LOG.debug("Requesting authentication at IdP.");
		// calculate authentication value
		String userPassword = config.user() + ":" + config.pass();
		String basicAuth = Base64.getEncoder().encodeToString(userPassword.getBytes(StandardCharsets.UTF_8));

		var req = HttpRequest.newBuilder(URI.create(config.ecpUrl()))
			.header("Content-Type", "text/xml")
			.POST(HttpRequest.BodyPublishers.ofString(authnReq))
			.header("Accept", "text/xml")
			.header("Authorization", "Basic " + basicAuth)
			.build();
		return sendRequest(c, req);
	}

	private String performAcsReq(HttpClient c, String authnRes) throws WebApplicationException, ProcessingException {
		LOG.debug("Requesting auth token at ACS url.");
		var req = HttpRequest.newBuilder(URI.create(config.acsUrl()))
			.header("Content-Type", "application/vnd.paos+xml")
			.POST(HttpRequest.BodyPublishers.ofString(authnRes))
			.header("Accept", "text/plain")
			.build();
		return sendRequest(c, req);
	}

}
