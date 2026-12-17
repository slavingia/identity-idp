# frozen_string_literal: true

module PassportChip
  # A CSCA master list (ICAO Doc 9303 part 12, section 9): a CMS SignedData
  # whose content is a set of country signing certificates, signed by a master
  # list signer that the publisher's own country signing certificate issued.
  # A country, or ICAO, publishes one to pass on the certificates it has
  # received from other countries and checked.
  class MasterList < SecurityObject
    CONTENT_TYPE = '2.23.136.1.1.2'
    LDIF_ATTRIBUTES = %w[pkdMasterListContent CscaMasterListData].freeze

    attr_reader :certificates

    alias_method :signer_certificate, :document_signer_certificate

    # The master lists in an LDIF export, such as a download of the ICAO
    # Public Key Directory.
    # @return [Array<String>] Each list, DER encoded
    def self.from_ldif(text)
      unfolded = text.gsub(/\r?\n /, '')
      unfolded.scan(/^(?:#{LDIF_ATTRIBUTES.join('|')})::\s*(\S+)\s*$/).map do |(encoded)|
        Base64.decode64(encoded)
      end
    end

    # Checks the list's own signature and that its signer was issued by one of
    # the given certificates, which the publisher makes known separately.
    # @param [Array<OpenSSL::X509::Certificate>] signer_roots
    # @raise [Error] :signature, :untrusted or :expired_certificate
    MAX_LIST_BYTES = 16 * 1024 * 1024

    def verify(signer_roots:, time: Time.zone.now)
      verify_signature
      TrustStore.new(certificates: signer_roots.map(&:to_pem))
        .verify(signer_certificate, time:)
      self
    end

    private

    def content_types
      [CONTENT_TYPE]
    end

    def max_bytes
      MAX_LIST_BYTES
    end

    def parse_content
      _version, list = OpenSSL::ASN1.decode(@content).value
      @certificates = list.value.map { |node| OpenSSL::X509::Certificate.new(node.to_der) }
    end
  end
end
