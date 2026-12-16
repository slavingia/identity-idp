# frozen_string_literal: true

module DigitalId
  # One request for a digital ID: a nonce and the key its answer must be
  # encrypted to. The private key stays on the server, in the session, and is
  # used once. The same nonce and key serve whichever protocol the wallet
  # answers in.
  class Request
    CURVE = 'prime256v1'
    KEY_ID = '1'
    VALID_FOR = 5.minutes.freeze

    attr_reader :nonce, :encryption_key

    def self.generate(nonce: SecureRandom.urlsafe_base64(32))
      new(nonce:, encryption_key: OpenSSL::PKey::EC.generate(CURVE))
    end

    def self.from_session(stored)
      return if stored.blank?
      new(nonce: stored['nonce'], encryption_key: OpenSSL::PKey.read(stored['key']))
    rescue OpenSSL::OpenSSLError
      nil
    end

    def initialize(nonce:, encryption_key:)
      @nonce = nonce
      @encryption_key = encryption_key
    end

    def to_session
      { 'nonce' => nonce, 'key' => encryption_key.to_pem }
    end

    # What a page passes to navigator.credentials.get, or an app to Credential Manager
    # @param [Array<String>] formats org_iso_mdoc and openid4vp_dc_api, in order of preference
    # @param [String] origin Where the request will be made from
    def digital_credential_requests(formats:, origin:, expected_origins: [origin])
      formats.filter_map do |format|
        case format
        when 'org_iso_mdoc'
          { protocol: 'org-iso-mdoc', data: iso_mdoc_request(origin:) }
        when 'openid4vp_dc_api'
          data = { request: openid4vp_request(expected_origins:) }
          { protocol: 'openid4vp-v1-signed', data: }
        end
      end
    end

    # ISO 18013-7 Annex C: ["dcapi", { nonce, recipientPublicKey }], base64url
    def iso_encryption_info
      Jose.encode64(
        CBOR.encode(
          ['dcapi', { 'nonce' => nonce.b, 'recipientPublicKey' => Cose.key(encryption_key) }],
        ),
      )
    end

    # A DeviceRequest of ISO 18013-5 section 8.3.2.1.2.1, each document
    # request signed as section 9.1.4 describes over the Annex C transcript.
    def iso_mdoc_request(origin:)
      certificate, key = Config.iso_mdoc_signer
      transcript = SessionTranscript.iso_dcapi(encryption_info: iso_encryption_info, origin:)
      doc_requests = Config.requested_documents.map do |doc_type, name_spaces|
        items = CBOR::Tagged.new(
          24,
          CBOR.encode(
            'docType' => doc_type,
            'nameSpaces' => name_spaces.transform_values { |names| names.index_with { false } },
          ),
        )
        authentication = CBOR.encode(
          CBOR::Tagged.new(24, CBOR.encode(['ReaderAuthentication', transcript, items])),
        )
        reader_auth = Cose.sign1(
          key, payload: authentication, detached: true,
               unprotected: { Cose::X5CHAIN => certificate.to_der }
        )
        { 'itemsRequest' => items, 'readerAuth' => reader_auth }
      end
      {
        deviceRequest: Jose.encode64(
          CBOR.encode('version' => '1.0', 'docRequests' => doc_requests),
        ),
        encryptionInfo: iso_encryption_info,
      }
    end

    # A signed OpenID4VP 1.0 request for the Digital Credentials API (appendix A.3.2.1)
    # @return [String] The request object, a JWS
    def openid4vp_request(expected_origins:)
      certificate, key = Config.openid4vp_signer
      fingerprint = OpenSSL::Digest::SHA256.digest(certificate.to_der)
      Jose.sign(
        {
          'response_type' => 'vp_token',
          'response_mode' => 'dc_api.jwt',
          'client_id' => "x509_hash:#{Jose.encode64(fingerprint)}",
          'expected_origins' => expected_origins,
          'nonce' => nonce,
          'dcql_query' => dcql_query,
          'client_metadata' => client_metadata,
        },
        key:,
        header: {
          'typ' => 'oauth-authz-req+jwt',
          'kid' => KEY_ID,
          'x5c' => [Base64.strict_encode64(certificate.to_der)],
        },
      )
    end

    private

    def dcql_query
      documents = Config.requested_documents
      credentials = documents.each_with_index.map do |(doc_type, name_spaces), index|
        {
          'id' => "id#{index}",
          'format' => 'mso_mdoc',
          'meta' => { 'doctype_value' => doc_type },
          'claims' => name_spaces.flat_map do |name_space, names|
            names.map { |name| { 'path' => [name_space, name], 'intent_to_retain' => false } }
          end,
        }
      end
      query = { 'credentials' => credentials }
      if credentials.size > 1
        query['credential_sets'] = [{ 'options' => credentials.map { |one| [one['id']] } }]
      end
      query
    end

    def client_metadata
      {
        'jwks' => {
          'keys' => [
            Jose.public_jwk(encryption_key, 'use' => 'enc', 'alg' => 'ECDH-ES', 'kid' => KEY_ID),
          ],
        },
        'vp_formats_supported' => {
          'mso_mdoc' => { 'deviceauth_alg_values' => [-7], 'issuerauth_alg_values' => [-7] },
        },
        'gw_rp_metadata_bytes' => Config.google_metadata,
      }.compact
    end
  end
end
