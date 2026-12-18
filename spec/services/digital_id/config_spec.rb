require 'rails_helper'

RSpec.describe DigitalId::Config do
  include DigitalIdHelper

  let(:reader_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:reader_certificate) do
    digital_id_certificate(subject: '/C=US/CN=Spec Reader', key: reader_key)
  end
  let(:enabled) { true }
  let(:in_app) { false }
  let(:attestation) { true }
  let(:trusted_issuers) { digital_id_trusted_issuers }
  let(:certificate) { reader_certificate.to_pem }

  before do
    allow(IdentityConfig.store).to receive_messages(
      digital_id_enabled: enabled,
      digital_id_in_app_enabled: in_app,
      native_app_attestation_enabled: attestation,
      digital_id_trusted_issuers: trusted_issuers,
      digital_id_openid4vp_certificate: certificate,
      digital_id_openid4vp_private_key: reader_key.to_pem,
    )
  end

  describe '.offered?' do
    it 'is true when the website can write a request for a wallet' do
      expect(described_class.offered?).to eq(true)
    end

    context 'when turned on with nothing else configured' do
      let(:trusted_issuers) { {} }
      let(:certificate) { '' }

      it 'is false, so the choice is not shown' do
        expect(described_class.offered?).to eq(false)
      end
    end

    context 'when no issuer is trusted' do
      let(:trusted_issuers) { {} }

      it 'is false' do
        expect(described_class.offered?).to eq(false)
      end
    end

    context 'when turned off' do
      let(:enabled) { false }

      it 'is false' do
        expect(described_class.offered?).to eq(false)
      end
    end
  end

  describe 'the native app path' do
    let(:in_app) { true }

    it 'is on with app attestation' do
      expect(FeatureManagement.digital_id_in_app_enabled?).to eq(true)
    end

    context 'without app attestation' do
      let(:attestation) { false }

      it 'is off, because no presentation could be accepted' do
        expect(FeatureManagement.digital_id_in_app_enabled?).to eq(false)
      end
    end
  end
end
