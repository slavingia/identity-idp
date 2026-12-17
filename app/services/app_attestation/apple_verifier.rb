# frozen_string_literal: true

module AppAttestation
  # Verifies App Attest attestations and assertions as described in Apple's
  # "Validating apps that connect to your server". Everything is checked in
  # process against Apple's App Attestation root; no request is made to Apple.
  class AppleVerifier
    PLATFORM = 'ios'
    FORMAT = 'apple-appattest'
    NONCE_EXTENSION_OID = '1.2.840.113635.100.8.2'
    PRODUCTION_AAGUID = "appattest\x00\x00\x00\x00\x00\x00\x00".b.freeze
    DEVELOPMENT_AAGUID = 'appattestdevelop'.b.freeze
    ROOT_CERTIFICATE_PATH = 'config/app_attestation/apple_app_attestation_root_ca.pem'

    def self.root_certificates
      @root_certificates ||= [
        OpenSSL::X509::Certificate.new(Rails.root.join(ROOT_CERTIFICATE_PATH).read),
      ].freeze
    end

    def initialize(app_ids:, allow_development:, root_certificates: nil, time: Time.zone.now)
      @app_ids = app_ids
      @allow_development = allow_development
      @root_certificates = root_certificates || self.class.root_certificates
      @time = time
    end

    def verify_attestation(attestation:, key_id:, client_data:)
      decoded = decode_cbor(attestation)
      raise Error.new(:format) if decoded['fmt'] != FORMAT

      auth_data = decoded['authData'].to_s.b
      certificates = Array(decoded.dig('attStmt', 'x5c')).map do |der|
        OpenSSL::X509::Certificate.new(der)
      end
      credential_certificate = certificates.first
      raise Error.new(:certificate_chain) if credential_certificate.nil?

      verify_certificate_chain(credential_certificate, certificates.drop(1))
      verify_nonce(credential_certificate, auth_data, client_data)
      verify_key_id(credential_certificate, key_id)
      app_id = verify_app_id(auth_data)
      raise Error.new(:counter) if counter(auth_data) != 0
      verify_environment(auth_data)
      verify_credential_id(auth_data, key_id)

      AttestedKey.new(
        platform: PLATFORM,
        key_id:,
        public_key: credential_certificate.public_key.to_der,
        app_id:,
      )
    rescue OpenSSL::OpenSSLError, CBOR::MalformedFormatError, EOFError, TypeError
      raise Error.new(:malformed)
    end

    # @return [Integer] the counter to store for the key
    def verify_assertion(assertion:, client_data:, public_key:, app_id:, stored_counter:)
      decoded = decode_cbor(assertion)
      auth_data = decoded['authenticatorData'].to_s.b
      signature = decoded['signature'].to_s.b
      nonce = OpenSSL::Digest::SHA256.digest(
        auth_data + OpenSSL::Digest::SHA256.digest(client_data),
      )

      key = OpenSSL::PKey.read(public_key)
      raise Error.new(:signature) if !key.verify('SHA256', signature, nonce)
      if auth_data.byteslice(0, 32) != OpenSSL::Digest::SHA256.digest(app_id)
        raise Error.new(:app_id)
      end
      raise Error.new(:counter) if counter(auth_data) <= stored_counter

      counter(auth_data)
    rescue OpenSSL::OpenSSLError, CBOR::MalformedFormatError, EOFError, TypeError
      raise Error.new(:malformed)
    end

    private

    attr_reader :app_ids, :allow_development, :root_certificates, :time

    def decode_cbor(encoded)
      decoded = CBOR.decode(Base64.decode64(encoded.to_s))
      raise Error.new(:malformed) if !decoded.is_a?(Hash)
      decoded
    end

    def verify_certificate_chain(certificate, intermediates)
      store = OpenSSL::X509::Store.new
      root_certificates.each { |root| store.add_cert(root) }
      store.time = time
      raise Error.new(:certificate_chain) if !store.verify(certificate, intermediates)
    end

    def verify_nonce(certificate, auth_data, client_data)
      extension = certificate.extensions.find { |ext| ext.oid == NONCE_EXTENSION_OID }
      raise Error.new(:nonce) if extension.nil?

      expected = OpenSSL::Digest::SHA256.digest(
        auth_data + OpenSSL::Digest::SHA256.digest(client_data),
      )
      actual = OpenSSL::ASN1.decode(extension.value_der).value.first.value.first.value
      raise Error.new(:nonce) if !secure_compare(actual, expected)
    end

    def verify_key_id(certificate, key_id)
      public_point = certificate.public_key.public_key.to_octet_string(:uncompressed)
      expected = OpenSSL::Digest::SHA256.digest(public_point)
      raise Error.new(:key_id) if !secure_compare(Base64.decode64(key_id.to_s), expected)
    end

    def verify_app_id(auth_data)
      rp_id_hash = auth_data.byteslice(0, 32)
      app_id = app_ids.find { |id| OpenSSL::Digest::SHA256.digest(id) == rp_id_hash }
      raise Error.new(:app_id) if app_id.nil?
      app_id
    end

    def verify_environment(auth_data)
      aaguid = auth_data.byteslice(37, 16)
      return if aaguid == PRODUCTION_AAGUID
      return if allow_development && aaguid == DEVELOPMENT_AAGUID
      raise Error.new(:environment)
    end

    def verify_credential_id(auth_data, key_id)
      length = auth_data.byteslice(53, 2).to_s.unpack1('n').to_i
      credential_id = auth_data.byteslice(55, length).to_s
      raise Error.new(:key_id) if !secure_compare(credential_id, Base64.decode64(key_id.to_s))
    end

    def counter(auth_data)
      auth_data.byteslice(33, 4).to_s.unpack1('N').to_i
    end

    def secure_compare(actual, expected)
      actual.to_s.bytesize == expected.bytesize &&
        OpenSSL.fixed_length_secure_compare(actual.to_s, expected)
    end
  end
end
