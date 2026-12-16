require 'rails_helper'

RSpec.describe PassportChip::DigitalIdVerifier do
  let(:trusted_issuers) { {} }
  let(:enabled) { true }

  before do
    allow(IdentityConfig.store).to receive(:passport_chip_digital_id_enabled).and_return(enabled)
    allow(IdentityConfig.store).to receive(:passport_chip_digital_id_trusted_issuers)
      .and_return(trusted_issuers)
  end

  describe '.for' do
    it 'finds a verifier for each format' do
      expect(described_class.formats).to eq(
        %w[apple_identity_document openid4vp_dc_api],
      )
      expect(described_class.formats.map { |format| described_class.for(format) }).to all(
        be < PassportChip::DigitalIdVerifiers::Base,
      )
    end

    it 'finds nothing for a format it does not know' do
      expect(described_class.for('harness')).to be_nil
      expect(described_class.for('samsung_wallet_rp')).to be_nil
      expect(described_class.for(nil)).to be_nil
    end
  end

  describe '.accepted_formats' do
    it 'is empty while no issuer is trusted' do
      expect(described_class.accepted_formats).to eq([])
    end

    context 'with a trusted issuer for one format' do
      let(:trusted_issuers) { { 'apple_identity_document' => ['-----BEGIN CERTIFICATE-----'] } }

      it 'is that format' do
        expect(described_class.accepted_formats).to eq(['apple_identity_document'])
      end

      context 'when the format needs a request the server cannot write yet' do
        let(:trusted_issuers) { { 'openid4vp_dc_api' => ['-----BEGIN CERTIFICATE-----'] } }

        it 'is empty' do
          expect(described_class.accepted_formats).to eq([])
        end
      end

      context 'when disabled' do
        let(:enabled) { false }

        it 'is empty' do
          expect(described_class.accepted_formats).to eq([])
        end
      end
    end
  end

  describe 'every verifier' do
    it 'refuses, and says what it lacks' do
      described_class.formats.each do |format|
        result = described_class.for(format).new(
          response: 'response', nonce: 'nonce',
        ).call

        expect(result.success?).to eq(false)
        expect(result.error).to eq(:digital_id_no_trusted_issuer)
        expect(result.missing).to be_present
      end
    end

    it 'still refuses with a trusted issuer, because none is implemented' do
      described_class.formats.each do |format|
        result = described_class.for(format).new(
          response: 'response', nonce: 'nonce', trusted_issuers: ['-----BEGIN CERTIFICATE-----'],
        ).call

        expect(result.error).to eq(:digital_id_unsupported)
      end
    end
  end

  describe '.element_names' do
    it 'reads the names for a format and document type from configuration' do
      allow(IdentityConfig.store).to receive(:passport_chip_digital_id_elements).and_return(
        'openid4vp_dc_api' => { 'org.iso.18013.5.1.mDL' => { 'family_name' => 'ns/family_name' } },
      )

      expect(
        described_class.element_names(
          format: 'openid4vp_dc_api',
          doc_type: 'org.iso.18013.5.1.mDL',
        ),
      ).to eq('family_name' => 'ns/family_name')
      expect(described_class.element_names(format: 'openid4vp_dc_api', doc_type: 'other')).to eq({})
    end
  end
end
