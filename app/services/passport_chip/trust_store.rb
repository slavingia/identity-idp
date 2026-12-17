# frozen_string_literal: true

module PassportChip
  # The country signing certificates (CSCA) that are trusted to have issued a
  # document signer, and the revocation lists those countries publish. ICAO's
  # chain is two levels deep, so it is checked directly: OpenSSL's own chain
  # building refuses the explicitly encoded curves many countries use.
  class TrustStore
    Verification = Struct.new(:issuer, :revocation_checked, keyword_init: true)

    def self.configured
      new(
        certificates: IdentityConfig.store.passport_chip_csca_certificates + bundled,
        revocation_lists: IdentityConfig.store.passport_chip_revocation_lists,
        revocation_required: IdentityConfig.store.passport_chip_revocation_required,
        expired_signer_accepted: IdentityConfig.store.passport_chip_expired_signer_accepted,
      )
    end

    # The certificates `rake passport_chip:refresh_master_lists` wrote from
    # master lists, read again when the file changes. A file older than the
    # configured age is not used.
    def self.bundled(now: Time.zone.now)
      path = IdentityConfig.store.passport_chip_csca_bundle_path
      return [] if path.blank? || !File.exist?(path)
      return [] if bundle_stale?(now:)
      modified = File.mtime(path)
      if @bundle.nil? || @bundle[:path] != path || @bundle[:modified] != modified
        pems = File.read(path).scan(/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/m)
        @bundle = { path:, modified:, pems: }
      end
      @bundle[:pems]
    end

    # @return [Integer, nil] whole days since the bundle was written
    def self.bundle_age_days(now: Time.zone.now)
      path = IdentityConfig.store.passport_chip_csca_bundle_path
      return if path.blank? || !File.exist?(path)
      ((now - File.mtime(path)) / 1.day).floor
    end

    def self.bundle_stale?(now: Time.zone.now)
      limit = IdentityConfig.store.passport_chip_csca_bundle_max_age_days
      age = bundle_age_days(now:)
      limit.positive? && !age.nil? && age > limit
    end

    def initialize(
      certificates:, revocation_lists: [], revocation_required: false,
      expired_signer_accepted: false
    )
      @certificates = certificates.map { |pem| OpenSSL::X509::Certificate.new(pem) }
      @revocation_lists = revocation_lists.map { |pem| OpenSSL::X509::CRL.new(pem) }
      @revocation_required = revocation_required
      @expired_signer_accepted = expired_signer_accepted
    end

    # @return [Verification] the country signing certificate, and whether a
    #   current revocation list from that country was consulted
    def verify(document_signer, time: Time.zone.now)
      issuer = issuer_of(document_signer, time)
      raise Error.new(:untrusted) if issuer.nil?
      raise Error.new(:expired_certificate) if !signer_valid_at?(document_signer, time)
      raise Error.new(:expired_certificate) if !valid_at?(issuer, time)

      lists = current_lists(issuer, time)
      raise Error.new(:revocation_unavailable) if lists.empty? && @revocation_required
      raise Error.new(:revoked) if revoked?(document_signer, lists)
      Verification.new(issuer:, revocation_checked: lists.any?)
    end

    private

    attr_reader :certificates, :revocation_lists

    # A country's key can appear in more than one certificate, its own and a
    # link certificate from its earlier key, so one that is within its
    # validity is preferred.
    def issuer_of(certificate, time)
      issuers = certificates.select do |candidate|
        candidate.subject.to_der == certificate.issuer.to_der &&
          certificate_authority?(candidate) &&
          certificate.verify(PublicKey.from_certificate(candidate))
      rescue OpenSSL::OpenSSLError, Error
        false
      end
      issuers.find { |candidate| valid_at?(candidate, time) } || issuers.first
    end

    # A certificate that says what it may be used for must say it may sign
    # certificates.
    def certificate_authority?(certificate)
      extensions = certificate.extensions.to_h { |extension| [extension.oid, extension.value] }
      constraints = extensions['basicConstraints']
      usage = extensions['keyUsage']
      (constraints.nil? || constraints.include?('CA:TRUE')) &&
        (usage.nil? || usage.include?('Certificate Sign'))
    end

    def valid_at?(certificate, time)
      certificate.not_before <= time && time <= certificate.not_after
    end

    def signer_valid_at?(certificate, time)
      return valid_at?(certificate, time) if !@expired_signer_accepted
      certificate.not_before <= time
    end

    # The revocation lists the country signed that are in force at the time.
    def current_lists(issuer, time)
      issuer_key = PublicKey.from_certificate(issuer)
      revocation_lists.select do |list|
        list.issuer.to_der == issuer.subject.to_der &&
          list.last_update <= time &&
          (list.next_update.nil? || time <= list.next_update) &&
          list.verify(issuer_key)
      end
    end

    def revoked?(certificate, lists)
      lists.any? do |list|
        list.revoked.any? { |entry| entry.serial == certificate.serial }
      end
    end
  end
end
