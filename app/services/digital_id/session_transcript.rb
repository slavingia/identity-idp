# frozen_string_literal: true

module DigitalId
  # The session transcript of ISO 18013-5 section 9.1.5.1 for each way a
  # response can reach the server without a reader. In all of them the device
  # engagement and reader key are absent and the third element, the handover,
  # ties the response to the request: to the nonce, and to who asked.
  module SessionTranscript
    module_function

    # Apple's Verify with Wallet in an app ("Build a session transcript").
    # @param [String] nonce What was given to PKIdentityRequest.nonce
    # @param [String] public_key_hash SHA-256 of the recipient public key
    def apple_in_app(nonce:, merchant_id:, team_id:, public_key_hash:)
      [
        nil, nil,
        ['AppleIdentityPresentment_1.0', nonce, text(merchant_id), text(team_id), public_key_hash.b]
      ]
    end

    # The mdoc request profile for the Digital Credentials API, ISO 18013-7
    # Annex C (protocol "org-iso-mdoc").
    # @param [String] encryption_info The base64url text sent as encryptionInfo
    # @param [String] origin The origin of the page that asked
    def iso_dcapi(encryption_info:, origin:)
      info = CBOR.encode([text(encryption_info), text(origin)])
      [nil, nil, ['dcapi', OpenSSL::Digest::SHA256.digest(info)]]
    end

    # OpenID for Verifiable Presentations 1.0, appendix B.2.6.2.
    # @param [String, nil] jwk_thumbprint Of the key the response is encrypted to
    def openid4vp_dcapi(origin:, nonce:, jwk_thumbprint:)
      info = CBOR.encode([text(origin), text(nonce), jwk_thumbprint&.b])
      [nil, nil, ['OpenID4VPDCAPIHandover', OpenSSL::Digest::SHA256.digest(info)]]
    end

    # CBOR writes a string as text or as bytes by its encoding, and a value
    # taken from a request, such as its origin, is not always marked as text.
    def text(value)
      value.to_s.dup.force_encoding(Encoding::UTF_8)
    end
  end
end
