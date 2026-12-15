# frozen_string_literal: true

module AppAttestation
  # Verifies Android hardware key attestation certificate chains and the
  # signatures made by the attested key. Everything is checked in process
  # against Google's hardware attestation roots; no request is made to Google.
  class AndroidVerifier
    PLATFORM = 'android'
    HARDWARE_SECURITY_LEVELS = %i[trusted_environment strong_box].freeze
    ROOT_OF_TRUST_TAG = AndroidKeyAttestation::AuthorizationList::ROOT_OF_TRUST_TAG
    APPLICATION_ID_TAG = AndroidKeyAttestation::AuthorizationList::ATTESTATION_APPLICATION_ID_TAG
    VERIFIED_BOOT_STATE_VERIFIED = 0

    def initialize(apps:, root_certificates: nil, time: Time.zone.now)
      @apps = apps
      @root_certificates = root_certificates.presence ||
                           AndroidKeyAttestation::Statement::GOOGLE_ROOT_CERTIFICATES
      @time = time
    end

    def verify_attestation(attestation:, key_id:, client_data:)
      certificates = Array(attestation).map do |encoded|
        OpenSSL::X509::Certificate.new(Base64.decode64(encoded.to_s))
      end
      raise Error.new(:certificate_chain) if certificates.empty?

      statement = AndroidKeyAttestation::Statement.new(*certificates)
      statement.verify_certificate_chain(root_certificates:, time:)
      statement.verify_challenge(OpenSSL::Digest::SHA256.digest(client_data))
      verify_security_level(statement)
      verify_key_properties(statement)
      verify_root_of_trust(statement)
      app_id = verify_application(statement)
      public_key = statement.attestation_certificate.public_key.to_der
      verify_key_id(public_key, key_id)

      AttestedKey.new(platform: PLATFORM, key_id:, public_key:, app_id:)
    rescue AndroidKeyAttestation::CertificateVerificationError
      raise Error.new(:certificate_chain)
    rescue AndroidKeyAttestation::ChallengeMismatchError
      raise Error.new(:nonce)
    rescue AndroidKeyAttestation::Error, OpenSSL::OpenSSLError, KeyError, TypeError,
           NoMethodError
      raise Error.new(:malformed)
    end

    def verify_assertion(assertion:, client_data:, public_key:)
      key = OpenSSL::PKey.read(public_key)
      signature = Base64.decode64(assertion.to_s)
      raise Error.new(:signature) if !key.verify('SHA256', signature, client_data)
    rescue OpenSSL::OpenSSLError
      raise Error.new(:malformed)
    end

    private

    attr_reader :apps, :root_certificates, :time

    def verify_security_level(statement)
      return if HARDWARE_SECURITY_LEVELS.include?(statement.attestation_security_level) &&
                HARDWARE_SECURITY_LEVELS.include?(statement.keymaster_security_level)
      raise Error.new(:security_level)
    end

    def verify_key_properties(statement)
      hardware = statement.tee_enforced
      return if hardware.origin == :generated && Array(hardware.purpose).include?(:sign)
      raise Error.new(:key_properties)
    end

    def verify_root_of_trust(statement)
      root_of_trust = statement.tee_enforced.find_by_tag(ROOT_OF_TRUST_TAG)&.value&.first&.value
      raise Error.new(:root_of_trust) if root_of_trust.nil?

      device_locked = root_of_trust[1].value
      verified_boot_state = root_of_trust[2].value.to_i
      return if device_locked == true && verified_boot_state == VERIFIED_BOOT_STATE_VERIFIED
      raise Error.new(:root_of_trust)
    end

    def verify_application(statement)
      encoded = statement.software_enforced.find_by_tag(APPLICATION_ID_TAG)&.value&.first&.value
      raise Error.new(:app_id) if encoded.nil?

      packages, digests = OpenSSL::ASN1.decode(encoded).value
      package_names = packages.value.map { |package| package.value.first.value }
      signature_digests = digests.value.map { |digest| digest.value.unpack1('H*') }

      app = apps.find do |candidate|
        package_names == [candidate['package_name']] &&
          (signature_digests & configured_digests(candidate)).present?
      end
      raise Error.new(:app_id) if app.nil?
      app['package_name']
    end

    def configured_digests(app)
      Array(app['sha256_cert_fingerprints']).map { |value| value.delete(':').downcase }
    end

    def verify_key_id(public_key, key_id)
      expected = OpenSSL::Digest::SHA256.digest(public_key)
      actual = Base64.decode64(key_id.to_s)
      return if actual.bytesize == expected.bytesize &&
                OpenSSL.fixed_length_secure_compare(actual, expected)
      raise Error.new(:key_id)
    end
  end
end
