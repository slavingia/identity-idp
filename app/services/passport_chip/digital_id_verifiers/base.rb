# frozen_string_literal: true

module PassportChip
  module DigitalIdVerifiers
    # What every format has to establish before its elements are believed:
    # the response decrypts with this server's key, the issuer's signature over
    # the element digests chains to an issuer this server trusts, the digests
    # match the elements, the device's signature covers a session transcript
    # built from this server's nonce and its own identity, and the document is
    # within its validity dates.
    #
    # None of the formats is implemented. Each subclass says what it lacks and
    # refuses, so a presentation never ties a person to a passport.
    class Base
      # @param [String] doc_type For example "org.iso.18013.5.1.mDL"
      # @param [String] response The response as the wallet returned it
      # @param [String] nonce The nonce string; the request nonce is its UTF-8 bytes
      # @param [String, nil] origin The web origin or app identity the request was made from
      # @param [Array<String>] trusted_issuers PEM certificates of trusted issuers
      def initialize(doc_type:, response:, nonce:, origin: nil, trusted_issuers: [])
        @doc_type = doc_type
        @response = response
        @nonce = nonce
        @origin = origin
        @trusted_issuers = trusted_issuers
      end

      def call
        DigitalIdVerifier::Result.new(
          success: false,
          elements: {},
          error: trusted_issuers.empty? ? :digital_id_no_trusted_issuer : :digital_id_unsupported,
          missing: self.class::MISSING,
        )
      end

      private

      attr_reader :doc_type, :response, :nonce, :origin, :trusted_issuers
    end
  end
end
