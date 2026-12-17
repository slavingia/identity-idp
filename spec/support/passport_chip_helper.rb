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

  def passport_certificate(
    subject:, key:, issuer_key: key, issuer: nil, not_after: 1.year.from_now,
    not_before: 1.year.ago
  )
    certificate = OpenSSL::X509::Certificate.new
    certificate.version = 2
    certificate.serial = SecureRandom.random_number(2 ** 64)
    certificate.subject = OpenSSL::X509::Name.parse(subject)
    certificate.issuer = issuer&.subject || certificate.subject
    certificate.public_key = key
    certificate.not_before = not_before
    certificate.not_after = not_after
    certificate.sign(issuer_key, 'SHA256')
    certificate
  end

  def passport_data_group_1(mrz = passport_mrz)
    inner = "\x5F\x1F".b + [mrz.bytesize].pack('C') + mrz.b
    "\x61".b + [inner.bytesize].pack('C') + inner
  end

  def passport_security_object(data_groups:, signer_key:, signer_certificate:, scheme: :default)
    content_info = passport_signed_data(
      content: passport_security_object_content(data_groups),
      content_type: '2.23.136.1.1.1',
      signer_key:, signer_certificate:, scheme:
    )
    OpenSSL::ASN1::ASN1Data.new([content_info], 23, :APPLICATION).to_der
  end

  # A CSCA master list (ICAO Doc 9303 part 12): certificates in a CMS
  # SignedData, signed by a master list signer.
  def passport_master_list(certificates:, signer_key:, signer_certificate:, included: [])
    content = OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::Integer.new(0),
        OpenSSL::ASN1::Set.new(certificates.map { |one| OpenSSL::ASN1.decode(one.to_der) }),
      ],
    ).to_der
    passport_signed_data(
      content:, content_type: '2.23.136.1.1.2', signer_key:, signer_certificate:, included:,
    ).to_der
  end

  def passport_security_object_content(data_groups)
    hashes = data_groups.map do |number, contents|
      OpenSSL::ASN1::Sequence.new(
        [
          OpenSSL::ASN1::Integer.new(number),
          OpenSSL::ASN1::OctetString.new(OpenSSL::Digest::SHA256.digest(contents)),
        ],
      )
    end
    OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::Integer.new(0),
        passport_algorithm(SHA256_OID),
        OpenSSL::ASN1::Sequence.new(hashes),
      ],
    ).to_der
  end

  def passport_signed_data(
    content:, content_type:, signer_key:, signer_certificate:, scheme: :default, included: []
  )
    attributes = [
      passport_attribute('1.2.840.113549.1.9.3', OpenSSL::ASN1::ObjectId.new(content_type)),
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
            OpenSSL::ASN1::ObjectId.new(content_type),
            OpenSSL::ASN1::ASN1Data.new(
              [OpenSSL::ASN1::OctetString.new(content)], 0, :CONTEXT_SPECIFIC
            ),
          ],
        ),
        OpenSSL::ASN1::ASN1Data.new(
          (included + [signer_certificate]).map { |one| OpenSSL::ASN1.decode(one.to_der) },
          0, :CONTEXT_SPECIFIC
        ),
        OpenSSL::ASN1::Set.new([signer_info]),
      ],
    )
    OpenSSL::ASN1::Sequence.new(
      [
        OpenSSL::ASN1::ObjectId.new('1.2.840.113549.1.7.2'),
        OpenSSL::ASN1::ASN1Data.new([signed_data], 0, :CONTEXT_SPECIFIC),
      ],
    )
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
    elsif scheme.is_a?(Array)
      oid, digest = scheme
      [passport_algorithm(oid, key.is_a?(OpenSSL::PKey::EC) ? nil : OpenSSL::ASN1::Null.new(nil)),
       key.sign(digest, data)]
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

  def passport_data_group_15(key)
    spki = key.public_to_der
    "\x6F".b + passport_der_length(spki.bytesize) + spki
  end

  def passport_data_group_14(active_authentication_algorithm)
    infos = OpenSSL::ASN1::Set.new(
      [
        OpenSSL::ASN1::Sequence.new(
          [
            OpenSSL::ASN1::ObjectId.new('2.23.136.1.1.5'),
            OpenSSL::ASN1::Integer.new(1),
            OpenSSL::ASN1::ObjectId.new(active_authentication_algorithm),
          ],
        ),
      ],
    ).to_der
    "\x6E".b + passport_der_length(infos.bytesize) + infos
  end

  def passport_data_group_14_with_chip_authentication
    infos = OpenSSL::ASN1::Set.new(
      [
        OpenSSL::ASN1::Sequence.new(
          [
            OpenSSL::ASN1::ObjectId.new('0.4.0.127.0.7.2.2.3.2.1'),
            OpenSSL::ASN1::Integer.new(1),
          ],
        ),
      ],
    ).to_der
    "\x6E".b + passport_der_length(infos.bytesize) + infos
  end

  def passport_revocation_list(issuer:, issuer_key:, serials: [], next_update: 1.day.from_now)
    list = OpenSSL::X509::CRL.new
    list.version = 1
    list.issuer = issuer.subject
    list.last_update = 2.days.ago
    list.next_update = next_update
    serials.each do |serial|
      revoked = OpenSSL::X509::Revoked.new
      revoked.serial = serial
      revoked.time = 2.days.ago
      list.add_revoked(revoked)
    end
    list.sign(issuer_key, 'SHA256')
    list.to_pem
  end

  # Makes this test's client the one that claimed a capture session, as its
  # first request for a chip read nonce would.
  def claim_passport_chip_capture_session(uuid)
    token = SecureRandom.hex(16)
    REDIS_THROTTLE_POOL.with { |client| client.set("passport_chip_claim:#{uuid}", token) }
    session[:passport_chip_claims] = { uuid => token }
  end

  def passport_der_length(length)
    return [length].pack('C') if length < 0x80
    bytes = [length].pack('N').sub(/\A\x00+/n, '')
    [0x80 | bytes.bytesize].pack('C') + bytes
  end

  # r followed by s, each as long as the curve's order (BSI TR-03111).
  def passport_plain_ecdsa(key, data, digest)
    size = (key.group.order.num_bits + 7) / 8
    r, s = OpenSSL::ASN1.decode(key.dsa_sign_asn1(OpenSSL::Digest.digest(digest, data))).value
    [r, s].map { |part| part.value.to_s(2).rjust(size, "\x00".b) }.join
  end

  # ISO/IEC 9796-2 scheme 1 with partial recovery, as a chip answers
  # INTERNAL AUTHENTICATE: 6A, the chip's random part, the hash of that part
  # and the challenge, and a trailer.
  def passport_iso9796_signature(key, challenge, trailer: :sha256)
    name, tail = trailer == :sha1 ? ['SHA1', "\xBC".b] : ['SHA256', "\x34\xCC".b]
    size = (key.n.num_bits + 7) / 8
    length = OpenSSL::Digest.new(name).digest_length
    m1 = SecureRandom.random_bytes(size - 1 - length - tail.bytesize)
    representative = "\x6A".b + m1 + OpenSSL::Digest.digest(name, m1 + challenge) + tail
    OpenSSL::BN.new(representative, 2).mod_exp(key.d, key.n).to_s(2).rjust(size, "\x00".b)
  end
end
