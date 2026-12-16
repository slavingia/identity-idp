# frozen_string_literal: true

module DigitalId
  # The two pieces of JOSE the OpenID4VP exchange needs: reading a response
  # encrypted with ECDH-ES to a P-256 key (RFC 7518 sections 4.6 and 5.3), and
  # signing a request with ES256 (RFC 7515). The bundled jwe gem does not
  # offer ECDH-ES.
  module Jose
    CURVE = 'prime256v1'
    ENCRYPTIONS = { 'A128GCM' => 16, 'A256GCM' => 32 }.freeze

    module_function

    def encode64(bytes)
      Base64.urlsafe_encode64(bytes, padding: false)
    end

    def decode64(text)
      Base64.urlsafe_decode64(text.to_s)
    rescue ArgumentError
      raise Error.new(:malformed)
    end

    # @return [Hash] The public key as a JWK
    def public_jwk(key, extra = {})
      point = key.public_key.to_octet_string(:uncompressed)
      {
        'kty' => 'EC',
        'crv' => 'P-256',
        'x' => encode64(point.byteslice(1, 32)),
        'y' => encode64(point.byteslice(33, 32)),
      }.merge(extra)
    end

    # The SHA-256 thumbprint of RFC 7638
    def thumbprint(jwk)
      members = jwk.slice('crv', 'kty', 'x', 'y').sort.to_h
      OpenSSL::Digest::SHA256.digest(JSON.generate(members))
    end

    def public_key_from_jwk(jwk)
      raise Error.new(:malformed) if jwk.to_h['kty'] != 'EC' || jwk['crv'] != 'P-256'
      x = decode64(jwk['x'])
      y = decode64(jwk['y'])
      raise Error.new(:malformed) if x.bytesize != 32 || y.bytesize != 32
      group = OpenSSL::PKey::EC::Group.new(CURVE)
      point = OpenSSL::PKey::EC::Point.new(group, OpenSSL::BN.new("\x04".b + x + y, 2))
      raise Error.new(:malformed) if !point.on_curve?
      point
    rescue OpenSSL::OpenSSLError
      raise Error.new(:malformed)
    end

    # @param [String] compact A JWE in compact serialization
    # @param [OpenSSL::PKey::EC] key The recipient's private key
    # @return [String] The plaintext
    def decrypt(compact, key)
      parts = compact.to_s.split('.', -1)
      raise Error.new(:malformed) if parts.size != 5 || parts[1].present?
      header = JSON.parse(decode64(parts[0]))
      key_length = ENCRYPTIONS[header['enc']]
      raise Error.new(:decryption) if header['alg'] != 'ECDH-ES' || key_length.nil?

      shared = key.dh_compute_key(public_key_from_jwk(header['epk']))
      content_key = concat_kdf(shared, header, key_length)
      cipher = OpenSSL::Cipher.new("aes-#{key_length * 8}-gcm").decrypt
      cipher.key = content_key
      cipher.iv = decode64(parts[2])
      cipher.auth_tag = decode64(parts[4])
      cipher.auth_data = parts[0]
      cipher.update(decode64(parts[3])) + cipher.final
    rescue JSON::ParserError
      raise Error.new(:malformed)
    rescue OpenSSL::OpenSSLError, ArgumentError
      raise Error.new(:decryption)
    end

    def concat_kdf(shared, header, key_length)
      other_info = [header['enc'], decode64(header['apu']), decode64(header['apv'])].map do |part|
        [part.bytesize].pack('N') + part.b
      end.join + [key_length * 8].pack('N')
      OpenSSL::Digest::SHA256.digest([1].pack('N') + shared + other_info).byteslice(0, key_length)
    end

    # @return [String] A JWS in compact serialization, signed with ES256
    def sign(payload, key:, header:)
      input = [header.merge('alg' => 'ES256'), payload].map do |part|
        encode64(JSON.generate(part))
      end.join('.')
      "#{input}.#{encode64(raw_signature(key.sign('SHA256', input)))}"
    end

    def raw_signature(der, size = 32)
      OpenSSL::ASN1.decode(der).value.map do |number|
        number.value.to_s(2).rjust(size, "\x00".b)
      end.join
    end

    def der_signature(raw)
      half = raw.bytesize / 2
      OpenSSL::ASN1::Sequence.new(
        [raw.byteslice(0, half), raw.byteslice(half, half)].map do |part|
          OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(part, 2))
        end,
      ).to_der
    end
  end
end
