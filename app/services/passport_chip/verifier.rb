# frozen_string_literal: true

module PassportChip
  # Passive authentication of a passport chip read (ICAO Doc 9303 part 11):
  # the data groups hash to the values in the security object, the security
  # object was signed by a document signer, and that signer was certified by a
  # country signing certificate the server trusts. Nothing here relies on the
  # device that read the chip.
  class Verifier
    Result = Struct.new(
      :success, :error, :mrz, :issuer, :copy_checks, :revocation_checked, :signature_scheme,
      keyword_init: true
    ) do
      alias_method :success?, :success
    end

    REQUIRED_DATA_GROUP = 1
    SECURITY_INFOS_DATA_GROUP = 14
    ACTIVE_AUTHENTICATION_DATA_GROUP = 15
    DATA_GROUP_NUMBERS = (1..16)
    MAX_DATA_GROUP_BYTES = 256 * 1024
    MAX_TOTAL_BYTES = 1024 * 1024
    CHIP_AUTHENTICATION_OID_PREFIXES = ['0.4.0.127.0.7.2.2.1.', '0.4.0.127.0.7.2.2.3.'].freeze

    def initialize(sod:, data_groups:, trust_store: TrustStore.configured, now: Time.zone.now)
      @sod = sod
      @data_groups = data_groups
      @trust_store = trust_store
      @now = now
    end

    def call
      verify_sizes
      raise Error.new(:data_group_missing) if data_groups[REQUIRED_DATA_GROUP].blank?

      security_object = SecurityObject.new(sod)
      security_object.verify_data_groups(data_groups)
      security_object.verify_signature
      copy_checks = copy_checks_offered(security_object.data_group_numbers)
      trusted = trust_store.verify(security_object.document_signer_certificate, time: now)
      mrz = Mrz.new(data_groups[REQUIRED_DATA_GROUP])
      raise Error.new(:unsupported_document) if !mrz.book?
      raise Error.new(:expired_document) if mrz.expiration_date < now.to_date

      Result.new(
        success: true,
        mrz:,
        issuer: trusted.issuer.subject.to_s,
        copy_checks:,
        revocation_checked: trusted.revocation_checked,
        signature_scheme: security_object.signature_scheme,
      )
    rescue Error => err
      Result.new(success: false, error: err.reason)
    end

    private

    attr_reader :sod, :data_groups, :trust_store, :now

    def verify_sizes
      valid = data_groups.is_a?(Hash) &&
              data_groups.keys.all? { |number| DATA_GROUP_NUMBERS.cover?(number) } &&
              data_groups.values.all? { |contents| contents.bytesize <= MAX_DATA_GROUP_BYTES } &&
              data_groups.values.sum(&:bytesize) <= MAX_TOTAL_BYTES
      raise Error.new(:malformed) if !valid
    end

    # Which ways of telling an original chip from a copy this chip has. The
    # country signed the list of data groups, so their presence is taken from
    # the security object and not from what the reader chose to send.
    def copy_checks_offered(signed_numbers)
      offered = []
      if signed_numbers.include?(ACTIVE_AUTHENTICATION_DATA_GROUP)
        raise Error.new(:data_group_missing) if data_groups[ACTIVE_AUTHENTICATION_DATA_GROUP].blank?
        offered << :active_authentication
      end
      if signed_numbers.include?(SECURITY_INFOS_DATA_GROUP)
        raise Error.new(:data_group_missing) if data_groups[SECURITY_INFOS_DATA_GROUP].blank?
        offered << :chip_authentication if chip_authentication_offered?
      end
      offered
    end

    def chip_authentication_offered?
      infos = OpenSSL::ASN1.decode(data_groups[SECURITY_INFOS_DATA_GROUP]).value.first
      infos.value.any? do |info|
        CHIP_AUTHENTICATION_OID_PREFIXES.any? { |prefix| info.value.first.oid.start_with?(prefix) }
      end
    rescue OpenSSL::OpenSSLError, NoMethodError, TypeError, SystemStackError
      raise Error.new(:malformed)
    end
  end
end
