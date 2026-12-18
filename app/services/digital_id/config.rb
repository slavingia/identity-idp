# frozen_string_literal: true

module DigitalId
  # Reads what the relying party holds for each wallet from configuration.
  # Everything is empty by default, and a format is offered only when all it
  # needs is present.
  module Config
    FORMATS = {
      'apple_identity_document' => :apple_identity_document,
      'org_iso_mdoc' => :org_iso_mdoc,
      'openid4vp_dc_api' => :openid4vp_dc_api,
    }.freeze
    PASSPORT_DERIVED = %w[org.iso.23220.photoid.1 com.google.wallet.idcard.1].freeze

    module_function

    def store
      IdentityConfig.store
    end

    # @return [Hash{String => Array<String>}] PEM issuer certificates by document type
    def trusted_issuers
      store.digital_id_trusted_issuers.to_h
    end

    # @return [Hash] Document type => namespace => element names to ask for,
    #   limited to the document types that have a trusted issuer
    def requested_documents
      store.digital_id_requested_documents.to_h.select do |doc_type, _elements|
        trusted_issuers[doc_type].present?
      end
    end

    # @return [Hash] What the match rule calls each element => "namespace/element"
    def element_names(doc_type)
      store.digital_id_elements.to_h[doc_type.to_s].to_h
    end

    def apple_private_key
      private_key(store.digital_id_apple_private_key)
    end

    def apple_merchant_id
      store.digital_id_apple_merchant_id.to_s
    end

    def apple_team_id
      store.digital_id_apple_team_id.to_s
    end

    def openid4vp_signer
      signer(store.digital_id_openid4vp_certificate, store.digital_id_openid4vp_private_key)
    end

    def iso_mdoc_signer
      signer(store.digital_id_iso_mdoc_certificate, store.digital_id_iso_mdoc_private_key)
    end

    def google_metadata
      store.digital_id_google_rp_metadata.presence
    end

    # @return [Array<String>] The formats a native app can use
    def app_formats
      return [] if requested_documents.empty?
      formats = []
      apple = apple_private_key && apple_merchant_id.present? && apple_team_id.present?
      formats << 'apple_identity_document' if apple
      formats << 'openid4vp_dc_api' if openid4vp_signer
      formats
    end

    # Whether the page that offers a wallet ID has anything to offer: a
    # request the browser can pass to a wallet, or the native app.
    def offered?
      return false if !IdentityConfig.store.digital_id_enabled
      web_formats.any? || (FeatureManagement.digital_id_in_app_enabled? && app_formats.any?)
    end

    # Whether the native app can present an ID from Apple Wallet to this server
    def app_offers_apple_wallet?
      FeatureManagement.digital_id_in_app_enabled? &&
        app_formats.include?('apple_identity_document')
    end

    # @return [Array<String>] The formats a web page can ask a browser for
    def web_formats
      return [] if requested_documents.empty?
      formats = []
      formats << 'org_iso_mdoc' if iso_mdoc_signer
      formats << 'openid4vp_dc_api' if openid4vp_signer
      formats
    end

    def signer(certificate, key)
      key = private_key(key)
      return if certificate.blank? || key.nil?
      [OpenSSL::X509::Certificate.new(certificate), key]
    rescue OpenSSL::OpenSSLError
      nil
    end

    def private_key(pem)
      OpenSSL::PKey.read(pem) if pem.present?
    rescue OpenSSL::OpenSSLError
      nil
    end
  end
end
