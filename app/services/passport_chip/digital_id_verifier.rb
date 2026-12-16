# frozen_string_literal: true

module PassportChip
  # Picks the verifier for a digital ID presentation by the format the app
  # names. Every format ends in an ISO 18013-5 mdoc; they differ in how the
  # response is wrapped and encrypted, what the request is bound to, and whose
  # certificate signs the document.
  module DigitalIdVerifier
    FORMATS = {
      'apple_identity_document' => 'PassportChip::DigitalIdVerifiers::AppleIdentityDocument',
      'openid4vp_mdoc' => 'PassportChip::DigitalIdVerifiers::Openid4vpMdoc',
      'samsung_wallet_mdoc' => 'PassportChip::DigitalIdVerifiers::SamsungWalletMdoc',
    }.freeze

    Result = Struct.new(:success, :elements, :error, :missing, keyword_init: true) do
      alias_method :success?, :success
    end

    def self.formats
      FORMATS.keys
    end

    # @param [String] format One of FORMATS
    # @return [Class, nil]
    def self.for(format)
      FORMATS[format.to_s]&.constantize
    end

    # The formats this server would accept: none without a trusted issuer.
    def self.accepted_formats
      return [] if !IdentityConfig.store.passport_chip_digital_id_enabled
      formats.select { |format| trusted_issuers(format).present? }
    end

    def self.trusted_issuers(format)
      Array(IdentityConfig.store.passport_chip_digital_id_trusted_issuers[format.to_s])
    end

    # @return [Hash] What the passport match rule calls each element, mapped to
    #   "namespace/element" in a document of this type
    def self.element_names(format:, doc_type:)
      IdentityConfig.store.passport_chip_digital_id_elements.dig(format.to_s, doc_type.to_s).to_h
    end
  end
end
