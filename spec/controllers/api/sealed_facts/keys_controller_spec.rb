require 'rails_helper'

RSpec.describe Api::SealedFacts::KeysController do
  let(:enabled) { true }
  let(:private_key) { OpenSSL::PKey::EC.generate('prime256v1') }

  before do
    allow(IdentityConfig.store).to receive(:sealed_facts_enabled).and_return(enabled)
    allow(IdentityConfig.store).to receive(:sealed_facts_signing_key)
      .and_return(private_key.to_pem)
  end

  describe '#index' do
    subject(:action) { get :index }

    it 'lists the public key seals are signed with, and who signs them' do
      action
      body = JSON.parse(response.body, symbolize_names: true)
      point = private_key.public_key.to_octet_string(:uncompressed)

      expect(response).to be_ok
      expect(body[:issuer]).to eq(Rails.application.routes.url_helpers.root_url)
      expect(body[:keys].size).to eq(1)
      expect(body[:keys].first).to include(kty: 'EC', crv: 'P-256', alg: 'ES256', use: 'sig')
      expect(Base64.urlsafe_decode64(body[:keys].first[:x])).to eq(point.byteslice(1, 32))
      expect(response.body).not_to include(Base64.urlsafe_encode64(private_key.private_key.to_s(2)))
    end

    it 'can be cached, since it is the same for everyone' do
      action

      expect(response.headers['Cache-Control']).to include('public')
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'responds not found' do
        action

        expect(response).to be_not_found
      end
    end

    context 'when switched on without a key' do
      before do
        allow(IdentityConfig.store).to receive(:sealed_facts_signing_key).and_return('')
      end

      it 'responds not found' do
        action

        expect(response).to be_not_found
      end
    end
  end
end
