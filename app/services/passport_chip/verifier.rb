# frozen_string_literal: true

module PassportChip
  # Passive authentication of a passport chip read (ICAO Doc 9303 part 11):
  # the data groups hash to the values in the security object, the security
  # object was signed by a document signer, and that signer was certified by a
  # country signing certificate the server trusts. Nothing here relies on the
  # device that read the chip.
  class Verifier
    Result = Struct.new(:success, :error, :mrz, :issuer, keyword_init: true) do
      alias_method :success?, :success
    end

    REQUIRED_DATA_GROUP = 1

    def initialize(sod:, data_groups:, trust_store: TrustStore.configured, now: Time.zone.now)
      @sod = sod
      @data_groups = data_groups
      @trust_store = trust_store
      @now = now
    end

    def call
      raise Error.new(:data_group_missing) if data_groups[REQUIRED_DATA_GROUP].blank?

      security_object = SecurityObject.new(sod)
      security_object.verify_data_groups(data_groups)
      security_object.verify_signature
      issuer = trust_store.verify(security_object.document_signer_certificate, time: now)
      mrz = Mrz.new(data_groups[REQUIRED_DATA_GROUP])
      raise Error.new(:unsupported_document) if !mrz.book?
      raise Error.new(:expired_document) if mrz.expiration_date < now.to_date

      Result.new(success: true, mrz:, issuer: issuer.subject.to_s)
    rescue Error => err
      Result.new(success: false, error: err.reason)
    end

    private

    attr_reader :sod, :data_groups, :trust_store, :now
  end
end
