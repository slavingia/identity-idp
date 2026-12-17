require 'rails_helper'

RSpec.describe PassportChip::Verifier do
  include PassportChipHelper

  subject(:result) do
    described_class.new(sod:, data_groups:, trust_store:).call
  end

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
  let(:mrz) { passport_mrz }
  let(:chip_data_groups) do
    { 1 => passport_data_group_1(mrz), 14 => passport_data_group_14('0.4.0.127.0.7.1.1.4.1.3') }
  end
  let(:data_groups) { chip_data_groups }
  let(:sod) do
    passport_security_object(
      data_groups: chip_data_groups,
      signer_key:,
      signer_certificate:,
      scheme:,
    )
  end
  let(:revocation_lists) { [] }
  let(:trust_store) do
    PassportChip::TrustStore.new(certificates: [country_certificate.to_pem], revocation_lists:)
  end

  it 'accepts a genuine read and returns what the chip says' do
    expect(result.success?).to eq(true)
    expect(result.error).to be_nil
    expect(result.mrz.last_name).to eq('ERIKSSON')
    expect(result.mrz.first_name).to eq('ANNA')
    expect(result.mrz.middle_name).to eq('MARIA')
    expect(result.mrz.document_number).to eq('L898902C3')
    expect(result.mrz.issuing_country_code).to eq('UTO')
    expect(result.mrz.birth_date).to eq(Date.new(1974, 8, 12))
    expect(result.mrz.expiration_date).to eq(Date.new(2032, 4, 15))
    expect(result.mrz.sex).to eq('female')
    expect(result.issuer).to include('Utopia CSCA')
  end

  context 'with a document signer that uses an RSA key' do
    let(:signer_key) { OpenSSL::PKey::RSA.generate(2048) }

    it 'accepts a PKCS #1 signature' do
      expect(result.success?).to eq(true)
    end

    context 'with an RSASSA-PSS signature' do
      let(:scheme) { :rsa_pss }

      it 'accepts it' do
        expect(result.success?).to eq(true)
      end
    end
  end

  context 'with certificates that spell their curve out in full' do
    let(:brainpool_country_key) { OpenSSL::PKey::EC.generate('brainpoolP256r1') }
    let(:country_key) { brainpool_country_key }
    let(:country_certificate) do
      passport_certificate_with_explicit_curve(
        passport_certificate(subject: '/C=UT/CN=Utopia CSCA', key: country_key),
        country_key,
      )
    end
    let(:signer_key) { OpenSSL::PKey::EC.generate('brainpoolP256r1') }
    let(:signer_certificate) do
      passport_certificate_with_explicit_curve(
        passport_certificate(
          subject: '/C=UT/CN=Utopia Document Signer',
          key: signer_key,
          issuer_key: country_key,
          issuer: country_certificate,
        ),
        country_key,
      )
    end

    it 'accepts a genuine read' do
      expect(result.error).to be_nil
      expect(result.success?).to eq(true)
    end
  end

  it 'refuses a data group that was changed after signing' do
    data_groups = chip_data_groups.merge(1 => passport_data_group_1(passport_mrz(expiry: '330415')))

    result = described_class.new(sod:, data_groups:, trust_store:).call

    expect(result.to_h).to include(success: false, error: :data_group_hash)
  end

  it 'refuses a data group the security object does not cover' do
    result = described_class.new(
      sod:, data_groups: chip_data_groups.merge(2 => 'a face'.b), trust_store:,
    ).call

    expect(result.to_h).to include(success: false, error: :data_group_hash)
  end

  it 'refuses a read without data group 1' do
    result = described_class.new(sod:, data_groups: chip_data_groups.except(1), trust_store:).call

    expect(result.to_h).to include(success: false, error: :data_group_missing)
  end

  it 'refuses a security object whose signature does not match' do
    forged_key = OpenSSL::PKey::EC.generate('prime256v1')
    sod = passport_security_object(
      data_groups: chip_data_groups, signer_key: forged_key, signer_certificate:,
    )

    result = described_class.new(sod:, data_groups:, trust_store:).call

    expect(result.to_h).to include(success: false, error: :signature)
  end

  it 'refuses a document signer that no trusted country certified' do
    other_country = passport_certificate(
      subject: '/C=UT/CN=Utopia CSCA',
      key: OpenSSL::PKey::EC.generate('prime256v1'),
    )
    trust_store = PassportChip::TrustStore.new(certificates: [other_country.to_pem])

    result = described_class.new(sod:, data_groups:, trust_store:).call

    expect(result.to_h).to include(success: false, error: :untrusted)
  end

  context 'with a document signer certificate that has expired' do
    let(:signer_not_after) { 1.day.ago }

    it 'refuses it' do
      expect(result.to_h).to include(success: false, error: :expired_certificate)
    end
  end

  context 'with a document signer the country has revoked' do
    let(:revocation_lists) do
      list = OpenSSL::X509::CRL.new
      list.version = 1
      list.issuer = country_certificate.subject
      list.last_update = 1.day.ago
      list.next_update = 1.day.from_now
      revoked = OpenSSL::X509::Revoked.new
      revoked.serial = signer_certificate.serial
      revoked.time = 1.day.ago
      list.add_revoked(revoked)
      list.sign(country_key, 'SHA256')
      [list.to_pem]
    end

    it 'refuses it' do
      expect(result.to_h).to include(success: false, error: :revoked)
    end
  end

  context 'with a passport that has expired' do
    let(:mrz) { passport_mrz(expiry: '200415') }

    it 'refuses it' do
      expect(result.to_h).to include(success: false, error: :expired_document)
    end
  end

  context 'with a document that is not a passport book' do
    let(:mrz) { passport_mrz(document_code: 'V<') }

    it 'refuses it' do
      expect(result.to_h).to include(success: false, error: :unsupported_document)
    end
  end

  context 'with a machine readable zone whose check digits are wrong' do
    let(:mrz) { passport_mrz.sub('L898902C3', 'L898902C4') }

    it 'refuses it' do
      expect(result.to_h).to include(success: false, error: :mrz)
    end
  end

  it 'refuses something that is not a security object' do
    result = described_class.new(sod: 'nonsense', data_groups:, trust_store:).call

    expect(result.to_h).to include(success: false, error: :malformed)
  end
end
