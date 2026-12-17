require 'rails_helper'

RSpec.describe 'Passport chip verification of untrusted input' do
  include PassportChipHelper

  let(:country_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:country_certificate) do
    passport_certificate(subject: '/C=UT/CN=Utopia CSCA', key: country_key)
  end
  let(:signer_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:signer_not_after) { 1.year.from_now }
  let(:signer_certificate) do
    passport_certificate(
      subject: '/C=UT/CN=Utopia Document Signer',
      key: signer_key,
      issuer_key: country_key,
      issuer: country_certificate,
      not_after: signer_not_after,
    )
  end
  let(:scheme) { :default }
  let(:chip_data_groups) { { 1 => passport_data_group_1 } }
  let(:data_groups) { chip_data_groups }
  let(:sod) do
    passport_security_object(
      data_groups: chip_data_groups, signer_key:, signer_certificate:, scheme:,
    )
  end
  let(:trust_options) { {} }
  let(:revocation_lists) { [] }
  let(:trust_store) do
    PassportChip::TrustStore.new(
      certificates: [country_certificate.to_pem], revocation_lists:, **trust_options,
    )
  end

  def verify(sod: self.sod, data_groups: self.data_groups)
    PassportChip::Verifier.new(sod:, data_groups:, trust_store:).call
  end

  describe 'malformed security objects' do
    it 'answers every truncation with an error and never an exception' do
      errors = (0...sod.bytesize).map { |length| verify(sod: sod.byteslice(0, length)).error }

      expect(errors).to all(be_a(Symbol))
      expect(errors.uniq - %i[malformed signature data_group_hash unsupported]).to eq([])
    end

    it 'accepts a changed byte only outside what the country signed' do
      content = passport_security_object_content(chip_data_groups)
      signed = (sod.index(content)...(sod.index(content) + content.bytesize)).to_a
      digest = OpenSSL::Digest::SHA256.digest(content)
      signed += (sod.index(digest)...(sod.index(digest) + digest.bytesize)).to_a
      original = verify

      accepted = (0...sod.bytesize).select do |offset|
        changed = sod.dup
        changed.setbyte(offset, changed.getbyte(offset) ^ 0x01)
        result = verify(sod: changed)
        expect(result.error).to be_a(Symbol) if !result.success?
        expect(result.mrz.text).to eq(original.mrz.text) if result.success?
        result.success?
      end

      expect(accepted & signed).to eq([])
      expect(accepted.size).to be < sod.bytesize / 20
    end

    it 'refuses bytes after the end of the structure' do
      expect(verify(sod: sod + "\x00\x00".b).to_h).to include(success: false, error: :malformed)
    end

    it 'refuses one that is larger than a chip holds' do
      large = "\x77".b + 'a' * PassportChip::SecurityObject::MAX_BYTES

      expect(verify(sod: large).to_h).to include(success: false, error: :malformed)
    end

    it 'refuses deep nesting without running out of stack' do
      nested = ''.b
      2000.times { nested = "\x30".b + passport_der_length(nested.bytesize) + nested }

      expect(verify(sod: nested).to_h).to include(success: false, error: :malformed)
    end

    it 'refuses random bytes' do
      random = Random.new(20261216)
      errors = Array.new(200) { verify(sod: random.bytes(random.rand(1..2048))).error }

      expect(errors.uniq).to eq([:malformed])
    end

    it 'refuses a signer that names a certificate the security object does not carry' do
      other = passport_certificate(
        subject: '/C=UT/CN=Another Signer', key: signer_key, issuer_key: country_key,
        issuer: country_certificate
      )
      content_info = passport_signed_data(
        content: passport_security_object_content(chip_data_groups),
        content_type: '2.23.136.1.1.1',
        signer_key:, signer_certificate: other
      )
      signed_data = content_info.value[1].value.first
      signed_data.value[3] = OpenSSL::ASN1::ASN1Data.new(
        [OpenSSL::ASN1.decode(signer_certificate.to_der)], 0, :CONTEXT_SPECIFIC
      )
      sod = OpenSSL::ASN1::ASN1Data.new([content_info], 23, :APPLICATION).to_der

      expect(verify(sod:).to_h).to include(success: false, error: :malformed)
    end
  end

  describe 'data groups' do
    it 'refuses a data group number a passport does not have' do
      expect(verify(data_groups: data_groups.merge(0 => 'x'.b)).error).to eq(:malformed)
      expect(verify(data_groups: data_groups.merge(17 => 'x'.b)).error).to eq(:malformed)
    end

    it 'refuses a data group that is larger than the limit' do
      large = 'a'.b * (PassportChip::Verifier::MAX_DATA_GROUP_BYTES + 1)

      expect(verify(data_groups: data_groups.merge(2 => large)).error).to eq(:malformed)
    end

    context 'when the country signed an Active Authentication key' do
      let(:chip_key) { OpenSSL::PKey::RSA.generate(2048) }
      let(:chip_data_groups) do
        { 1 => passport_data_group_1, 15 => passport_data_group_15(chip_key) }
      end

      it 'says the chip offers Active Authentication' do
        expect(verify.to_h).to include(success: true, copy_checks: [:active_authentication])
      end

      it 'refuses a read that leaves the key out' do
        result = verify(data_groups: chip_data_groups.except(15))

        expect(result.to_h).to include(success: false, error: :data_group_missing)
      end
    end

    context 'when the signed security infos name Chip Authentication' do
      let(:chip_data_groups) do
        { 1 => passport_data_group_1, 14 => passport_data_group_14_with_chip_authentication }
      end

      it 'says the chip offers Chip Authentication' do
        expect(verify.to_h).to include(success: true, copy_checks: [:chip_authentication])
      end

      it 'refuses a read that leaves the security infos out' do
        result = verify(data_groups: chip_data_groups.except(14))

        expect(result.to_h).to include(success: false, error: :data_group_missing)
      end
    end

    context 'when the security infos cannot be read' do
      let(:chip_data_groups) { { 1 => passport_data_group_1, 14 => 'security infos'.b } }

      it 'refuses the read' do
        expect(verify.to_h).to include(success: false, error: :malformed)
      end
    end

    it 'says so when the chip offers no check against a copy' do
      expect(verify.to_h).to include(success: true, copy_checks: [])
    end
  end

  describe 'signature schemes' do
    schemes = {
      'RSA PKCS #1 v1.5 with SHA-1' => [:rsa, ['1.2.840.113549.1.1.5', 'SHA1'], 'rsa_sha1'],
      'RSA PKCS #1 v1.5 with SHA-224' => [:rsa, ['1.2.840.113549.1.1.14', 'SHA224'], 'rsa_sha224'],
      'RSA PKCS #1 v1.5 with SHA-256' => [:rsa, ['1.2.840.113549.1.1.11', 'SHA256'], 'rsa_sha256'],
      'RSA PKCS #1 v1.5 with SHA-384' => [:rsa, ['1.2.840.113549.1.1.12', 'SHA384'], 'rsa_sha384'],
      'RSA PKCS #1 v1.5 with SHA-512' => [:rsa, ['1.2.840.113549.1.1.13', 'SHA512'], 'rsa_sha512'],
      'RSASSA-PSS with SHA-256' => [:rsa, :rsa_pss, 'rsa_pss_sha256'],
      'ECDSA with SHA-1' => ['prime256v1', ['1.2.840.10045.4.1', 'SHA1'], 'ecdsa_sha1'],
      'ECDSA with SHA-224' => ['secp224r1', ['1.2.840.10045.4.3.1', 'SHA224'], 'ecdsa_sha224'],
      'ECDSA with SHA-256' => ['prime256v1', ['1.2.840.10045.4.3.2', 'SHA256'], 'ecdsa_sha256'],
      'ECDSA with SHA-384' => ['secp384r1', ['1.2.840.10045.4.3.3', 'SHA384'], 'ecdsa_sha384'],
      'ECDSA with SHA-512' => ['secp521r1', ['1.2.840.10045.4.3.4', 'SHA512'], 'ecdsa_sha512'],
      'ECDSA on brainpoolP384r1' => [
        'brainpoolP384r1', ['1.2.840.10045.4.3.3', 'SHA384'], 'ecdsa_sha384'
      ],
      'ECDSA on brainpoolP512r1' => [
        'brainpoolP512r1', ['1.2.840.10045.4.3.4', 'SHA512'], 'ecdsa_sha512'
      ],
    }
    rsa_key = OpenSSL::PKey::RSA.generate(2048)

    schemes.each do |name, (key_kind, scheme_value, label)|
      context "with #{name}" do
        let(:signer_key) { key_kind == :rsa ? rsa_key : OpenSSL::PKey::EC.generate(key_kind) }
        let(:scheme) { scheme_value }

        it 'accepts the signature and names the scheme' do
          expect(verify.to_h).to include(success: true, error: nil, signature_scheme: label)
        end

        it 'refuses a signature made with another key' do
          other = OpenSSL::PKey::RSA.generate(2048) if key_kind == :rsa
          other ||= OpenSSL::PKey::EC.generate(key_kind)
          sod = passport_security_object(
            data_groups: chip_data_groups, signer_key: other, signer_certificate:, scheme:,
          )

          expect(verify(sod:).to_h).to include(success: false, error: :signature)
        end
      end
    end

    it 'refuses a signature algorithm it does not know' do
      sod = passport_security_object(
        data_groups: chip_data_groups, signer_key:, signer_certificate:,
        scheme: ['1.2.840.10040.4.3', 'SHA256']
      )

      expect(verify(sod:).to_h).to include(success: false, error: :unsupported)
    end
  end

  describe 'curves written out in full' do
    PassportChip::PublicKey::CURVES.each do |curve|
      it "reads a #{curve} key" do
        key = OpenSSL::PKey::EC.generate(curve)
        certificate = passport_certificate_with_explicit_curve(
          passport_certificate(subject: '/C=UT/CN=Explicit', key:), key
        )

        read = PassportChip::PublicKey.from_certificate(certificate)

        expect(read.group.curve_name).to eq(curve)
        expect(read.public_to_der).to eq(key.public_to_der)
      end
    end

    it 'refuses a curve that shares a prime with a known curve and differs elsewhere' do
      key = OpenSSL::PKey::EC.generate('prime256v1')
      group = OpenSSL::PKey::EC::Group.new(key.group)
      group.asn1_flag = OpenSSL::PKey::EC::EXPLICIT_CURVE
      parameters = OpenSSL::ASN1.decode(group.to_der)
      parameters.value[2].value[1] = OpenSSL::ASN1::OctetString.new(
        parameters.value[2].value[1].value.sub(/.\z/mn) { |byte| (byte.ord ^ 1).chr },
      )
      spki = OpenSSL::ASN1::Sequence.new(
        [
          OpenSSL::ASN1::Sequence.new(
            [OpenSSL::ASN1::ObjectId.new('1.2.840.10045.2.1'), parameters],
          ),
          OpenSSL::ASN1::BitString.new(key.public_key.to_octet_string(:uncompressed)),
        ],
      ).to_der

      expect { PassportChip::PublicKey.from_spki(spki) }.to raise_error(
        an_instance_of(PassportChip::Error).and(having_attributes(reason: :unsupported_key)),
      )
    end

    it 'refuses a curve it does not list' do
      key = OpenSSL::PKey::EC.generate('secp256k1')
      certificate = passport_certificate_with_explicit_curve(
        passport_certificate(subject: '/C=UT/CN=Explicit', key:), key
      )

      expect { PassportChip::PublicKey.from_certificate(certificate) }.to raise_error(
        an_instance_of(PassportChip::Error).and(having_attributes(reason: :unsupported_key)),
      )
    end
  end

  describe 'trust' do
    it 'says no revocation list was consulted when the country has none' do
      expect(verify.to_h).to include(success: true, revocation_checked: false)
    end

    context 'with a current revocation list that does not name the signer' do
      let(:revocation_lists) do
        [passport_revocation_list(issuer: country_certificate, issuer_key: country_key)]
      end

      it 'accepts the read and says the list was consulted' do
        expect(verify.to_h).to include(success: true, revocation_checked: true)
      end
    end

    context 'with a revocation list past its next update that names the signer' do
      let(:revocation_lists) do
        [
          passport_revocation_list(
            issuer: country_certificate, issuer_key: country_key,
            serials: [signer_certificate.serial], next_update: 1.day.ago
          ),
        ]
      end

      it 'does not rely on the stale list' do
        expect(verify.to_h).to include(success: true, revocation_checked: false)
      end

      context 'when a current list is required' do
        let(:trust_options) { { revocation_required: true } }

        it 'refuses the read' do
          expect(verify.to_h).to include(success: false, error: :revocation_unavailable)
        end
      end
    end

    context 'with a revocation list signed by someone else' do
      let(:revocation_lists) do
        [
          passport_revocation_list(
            issuer: country_certificate, issuer_key: OpenSSL::PKey::EC.generate('prime256v1'),
            serials: [signer_certificate.serial]
          ),
        ]
      end

      it 'ignores it' do
        expect(verify.to_h).to include(success: true, revocation_checked: false)
      end
    end

    context 'with a signer certificate that has expired' do
      let(:signer_not_after) { 1.day.ago }

      it 'refuses the read' do
        expect(verify.to_h).to include(success: false, error: :expired_certificate)
      end

      context 'when expired signer certificates are accepted' do
        let(:trust_options) { { expired_signer_accepted: true } }

        it 'accepts the read' do
          expect(verify.to_h).to include(success: true)
        end
      end
    end

    context 'with a country certificate that says it is not a certificate authority' do
      let(:country_certificate) do
        certificate = passport_certificate(subject: '/C=UT/CN=Utopia CSCA', key: country_key)
        factory = OpenSSL::X509::ExtensionFactory.new(certificate, certificate)
        certificate.add_extension(factory.create_extension('basicConstraints', 'CA:FALSE', true))
        certificate.sign(country_key, 'SHA256')
        certificate
      end

      it 'does not trust what it signed' do
        expect(verify.to_h).to include(success: false, error: :untrusted)
      end
    end

    context 'with a country certificate whose key may not sign certificates' do
      let(:country_certificate) do
        certificate = passport_certificate(subject: '/C=UT/CN=Utopia CSCA', key: country_key)
        factory = OpenSSL::X509::ExtensionFactory.new(certificate, certificate)
        certificate.add_extension(factory.create_extension('keyUsage', 'digitalSignature', true))
        certificate.sign(country_key, 'SHA256')
        certificate
      end

      it 'does not trust what it signed' do
        expect(verify.to_h).to include(success: false, error: :untrusted)
      end
    end
  end
end
