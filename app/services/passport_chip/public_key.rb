# frozen_string_literal: true

module PassportChip
  # Reads the public key of a certificate. Many countries encode elliptic curve
  # keys with the curve written out in full instead of by name, which OpenSSL
  # will not accept in a certificate chain. Such a key is matched to the named
  # curve it describes and rebuilt, so that it can be used to verify signatures.
  module PublicKey
    EC_PUBLIC_KEY_OID = '1.2.840.10045.2.1'
    CURVES = %w[
      prime256v1 secp384r1 secp521r1 secp224r1
      brainpoolP224r1 brainpoolP256r1 brainpoolP320r1 brainpoolP384r1 brainpoolP512r1
    ].freeze

    module_function

    def from_certificate(certificate)
      from_spki(subject_public_key_info(certificate))
    end

    def from_spki(spki_der)
      spki = OpenSSL::ASN1.decode(spki_der)
      algorithm, parameters = spki.value.first.value
      if algorithm.oid == EC_PUBLIC_KEY_OID && parameters.is_a?(OpenSSL::ASN1::Sequence)
        return named_curve_key(parameters, spki.value.last.value)
      end

      OpenSSL::PKey.read(spki_der)
    rescue OpenSSL::OpenSSLError, NoMethodError, TypeError
      raise Error.new(:unsupported_key)
    end

    def subject_public_key_info(certificate)
      tbs_certificate = OpenSSL::ASN1.decode(certificate.to_der).value.first.value
      offset = tbs_certificate.first.tag_class == :CONTEXT_SPECIFIC ? 6 : 5
      tbs_certificate[offset].to_der
    end

    def named_curve_key(explicit_parameters, point)
      described = curve_description(explicit_parameters)
      curve = CURVES.find do |name|
        group = OpenSSL::PKey::EC::Group.new(name)
        named = named_description(group)
        named = named.except(:cofactor) if described[:cofactor].nil?
        named == described.except(:base).compact && same_base?(group, described[:base])
      end
      raise Error.new(:unsupported_key) if curve.nil?

      OpenSSL::PKey.read(
        OpenSSL::ASN1::Sequence.new(
          [
            OpenSSL::ASN1::Sequence.new(
              [OpenSSL::ASN1::ObjectId.new(EC_PUBLIC_KEY_OID), OpenSSL::ASN1::ObjectId.new(curve)],
            ),
            OpenSSL::ASN1::BitString.new(point),
          ],
        ).to_der,
      )
    end

    def curve_description(parameters)
      _version, field, curve, base, order, cofactor = parameters.value
      {
        prime: field.value[1].value.to_i,
        a: OpenSSL::BN.new(curve.value[0].value, 2).to_i,
        b: OpenSSL::BN.new(curve.value[1].value, 2).to_i,
        order: order.value.to_i,
        cofactor: cofactor ? cofactor.value.to_i : nil,
        base: base.value,
      }
    end

    def named_description(group)
      @named_descriptions ||= {}
      @named_descriptions[group.curve_name] ||= begin
        explicit = OpenSSL::PKey::EC::Group.new(group)
        explicit.asn1_flag = OpenSSL::PKey::EC::EXPLICIT_CURVE
        curve_description(OpenSSL::ASN1.decode(explicit.to_der)).except(:base)
      end
    end

    def same_base?(group, encoded)
      OpenSSL::PKey::EC::Point.new(group, OpenSSL::BN.new(encoded, 2)) == group.generator
    rescue OpenSSL::OpenSSLError
      false
    end
  end
end
