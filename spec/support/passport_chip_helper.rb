# Builds the files of an electronic passport chip, signed by a country signing
# certificate and document signer made for the test, in the form ICAO Doc 9303
# describes.
module PassportChipHelper
  SHA256_OID = '2.16.840.1.101.3.4.2.1'.freeze
  def passport_mrz(expiry: '320415', document_code: 'P<', issuing_country: 'UTO')
    digit = ->(value) { PassportChip::Mrz.check_digit(value).to_s }
    number = 'L898902C3'
    birth = '740812'
    optional = 'ZE184226B<<<<<'
    optional_digit = digit.call(optional)
    line2 = number + digit.call(number) + issuing_country + birth + digit.call(birth) + 'F' +
            expiry + digit.call(expiry) + optional + optional_digit
    composite = line2[0, 10] + line2[13, 7] + line2[21, 22]
    "#{document_code}#{issuing_country}ERIKSSON<<ANNA<MARIA".ljust(44, '<') +
      line2 + digit.call(composite)
  end

  def passport_certificate(subject:, key:, issuer_key: key, issuer: nil, not_after: 1.year.from_now)
    certificate = OpenSSL::X509::Certificate.new
    certificate.version = 2
    certificate.serial = SecureRandom.random_number(2**64)
    certificate.subject = OpenSSL::X509::Name.parse(subject)
    certificate.issuer = issuer&.subject || certificate.subject
    certificate.public_key = key
    certificate.not_before = 1.year.ago
    certificate.not_after = not_after
    certificate.sign(issuer_key, 'SHA256')
    certificate
  end

  def passport_data_group_1(mrz = passport_mrz)
    inner = "\x5F\x1F".b + [mrz.bytesize].pack('C') + mrz.b
    "\x61".b + [inner.bytesize].pack('C') + inner
  end

  def passport_security_object(data_groups:, signer_key:, signer_certificate:, scheme: :default)
    hashes = data_groups.map do |number, contents|
      OpenSSL::ASN1::Sequence.new(
        [
          OpenSSL::ASN1::Integer.new(number),
          OpenSSL::ASN1::OctetString.new(OpenSSL::Digest::SHA256.digest(contents)),
        ],
      )
    end
    content = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::Integer.new(0),
        passport_algorithm(SHA256_OID),
        OpenSSL::ASN1::Sequence.new(hashes),
      ],
    ).to_der
    attributes = [
      passport_attribute('1.2.840.113549.1.9.3', OpenSSL::ASN1::ObjectId.new('2.23.136.1.1.1')),
      passport_attribute(
        '1.2.840.113549.1.9.4',
        OpenSSL::ASN1::OctetString.new(OpenSSL::Digest::SHA256.digest(content)),
      ),
    ]
    to_sign = OpenSSL::ASN1::Set.new(attributes).to_der
    signature_algorithm, signature = passport_signature(signer_key, to_sign, scheme)
    signer_info = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::Integer.new(1),
        OpenSSL::ASN1::Sequence.new(
          [
            OpenSSL::ASN1.decode(signer_certificate.issuer.to_der),
            OpenSSL::ASN1::Integer.new(signer_certificate.serial),
          ],
        ),
        passport_algorithm(SHA256_OID),
        OpenSSL::ASN1::Set.new(attributes, 0, :IMPLICIT),
        signature_algorithm,
        OpenSSL::ASN1::OctetString.new(signature),
      ],
    )
    signed_data = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::Integer.new(3),
        OpenSSL::ASN1::Set.new([passport_algorithm(SHA256_OID)]),
        OpenSSL::ASN1::Sequence.new(
          [
            OpenSSL::ASN1::ObjectId.new('2.23.136.1.1.1'),
            OpenSSL::ASN1::ASN1Data.new(
              [OpenSSL::ASN1::OctetString.new(content)], 0, :CONTEXT_SPECIFIC
            ),
          ],
        ),
        OpenSSL::ASN1::ASN1Data.new(
          [OpenSSL::ASN1.decode(signer_certificate.to_der)], 0, :CONTEXT_SPECIFIC
        ),
        OpenSSL::ASN1::Set.new([signer_info]),
      ],
    )
    content_info = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::ObjectId.new('1.2.840.113549.1.7.2'),
        OpenSSL::ASN1::ASN1Data.new([signed_data], 0, :CONTEXT_SPECIFIC),
      ],
    )
    OpenSSL::ASN1::ASN1Data.new([content_info], 23, :APPLICATION).to_der
  end

  def passport_algorithm(oid, parameters = OpenSSL::ASN1::Null.new(nil))
    OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new(oid), parameters].compact)
  end

  def passport_attribute(oid, value)
    OpenSSL::ASN1::Sequence.new(
      [OpenSSL::ASN1::ObjectId.new(oid), OpenSSL::ASN1::Set.new([value])],
    )
  end

  def passport_signature(key, data, scheme)
    if scheme == :rsa_pss
      parameters = OpenSSL::ASN1::Sequence.new(
        [
          OpenSSL::ASN1::ASN1Data.new([passport_algorithm(SHA256_OID)], 0, :CONTEXT_SPECIFIC),
          OpenSSL::ASN1::ASN1Data.new(
            [passport_algorithm('1.2.840.113549.1.1.8', passport_algorithm(SHA256_OID))],
            1,
            :CONTEXT_SPECIFIC,
          ),
          OpenSSL::ASN1::ASN1Data.new([OpenSSL::ASN1::Integer.new(32)], 2, :CONTEXT_SPECIFIC),
        ],
      )
      [
        passport_algorithm('1.2.840.113549.1.1.10', parameters),
        key.sign_pss('SHA256', data, salt_length: 32, mgf1_hash: 'SHA256'),
      ]
    elsif key.is_a?(OpenSSL::PKey::EC)
      [passport_algorithm('1.2.840.10045.4.3.2', nil), key.sign('SHA256', data)]
    else
      [passport_algorithm('1.2.840.113549.1.1.11'), key.sign('SHA256', data)]
    end
  end

  # Re-encodes a certificate so that its elliptic curve key spells the curve
  # out in full, as many countries' certificates do, and signs it again.
  def passport_certificate_with_explicit_curve(certificate, issuer_key)
    group = OpenSSL::PKey::EC::Group.new(certificate.public_key.group)
    group.asn1_flag = OpenSSL::PKey::EC::EXPLICIT_CURVE
    decoded = OpenSSL::ASN1.decode(certificate.to_der)
    tbs_certificate = decoded.value.first
    public_key_info = tbs_certificate.value[6]
    public_key_info.value.first.value[1] = OpenSSL::ASN1.decode(group.to_der)
    tbs_der = tbs_certificate.to_der
    OpenSSL::X509::Certificate.new(
      OpenSSL::ASN1::Sequence.new(
        [
          OpenSSL::ASN1.decode(tbs_der),
          decoded.value[1],
          OpenSSL::ASN1::BitString.new(issuer_key.sign('SHA256', tbs_der)),
        ],
      ).to_der,
    )
  end
end
