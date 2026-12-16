# frozen_string_literal: true

module PassportChip
  # The country signing certificates (CSCA) that are trusted to have issued a
  # document signer, and the revocation lists those countries publish. ICAO's
  # chain is two levels deep, so it is checked directly: OpenSSL's own chain
  # building refuses the explicitly encoded curves many countries use.
  class TrustStore
    def self.configured
      new(
        certificates: IdentityConfig.store.passport_chip_csca_certificates,
        revocation_lists: IdentityConfig.store.passport_chip_revocation_lists,
      )
    end

    def initialize(certificates:, revocation_lists: [])
      @certificates = certificates.map { |pem| OpenSSL::X509::Certificate.new(pem) }
      @revocation_lists = revocation_lists.map { |pem| OpenSSL::X509::CRL.new(pem) }
    end

    # @return [OpenSSL::X509::Certificate] the country signing certificate
    def verify(document_signer, time: Time.zone.now)
      issuer = issuer_of(document_signer)
      raise Error.new(:untrusted) if issuer.nil?
      raise Error.new(:expired_certificate) if !valid_at?(document_signer, time)
      raise Error.new(:expired_certificate) if !valid_at?(issuer, time)
      raise Error.new(:revoked) if revoked?(document_signer, issuer)
      issuer
    end

    private

    attr_reader :certificates, :revocation_lists

    def issuer_of(certificate)
      certificates.find do |candidate|
        candidate.subject.to_der == certificate.issuer.to_der &&
          certificate.verify(PublicKey.from_certificate(candidate))
      rescue OpenSSL::OpenSSLError, Error
        false
      end
    end

    def valid_at?(certificate, time)
      certificate.not_before <= time && time <= certificate.not_after
    end

    def revoked?(certificate, issuer)
      issuer_key = PublicKey.from_certificate(issuer)
      revocation_lists.any? do |list|
        list.issuer.to_der == issuer.subject.to_der &&
          list.verify(issuer_key) &&
          list.revoked.any? { |entry| entry.serial == certificate.serial }
      end
    end
  end
end
