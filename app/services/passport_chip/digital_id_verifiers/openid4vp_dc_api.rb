# frozen_string_literal: true

module PassportChip
  module DigitalIdVerifiers
    # An OpenID for Verifiable Presentations 1.0 response carrying an mdoc,
    # returned through Android's Credential Manager or a browser's Digital
    # Credentials API with response mode dc_api.jwt. The app passes on a
    # request this server writes and signs, so the format is not offered until
    # the server can write one.
    class Openid4vpDcApi < Base
      SERVER_WRITES_REQUEST = true

      MISSING = [
        'building the request: a DCQL query, the nonce, and the encryption public key in ' \
          'client_metadata, signed with a reader certificate when the wallet requires one',
        'JWE decryption of the response with the private key for that public key, giving ' \
          'the vp_token',
        'the session transcript with the OpenID4VP Digital Credentials API handover, built ' \
          'from the calling origin, the nonce and the encryption key thumbprint',
        'ISO 18013-5 clause 9 checks of the DeviceResponse: issuer signature and chain, ' \
          'element digests, device signature over the transcript, validity',
        'the issuer certificates to trust for each document type',
      ].freeze
    end
  end
end
