require 'rails_helper'

RSpec.describe Api::SealedFacts::ChallengesController do
  let(:enabled) { true }
  let(:access_token) { SecureRandom.hex }
  let(:identity) do
    create(
      :service_provider_identity,
      rails_session_id: SecureRandom.hex,
      access_token:,
      user: create(:user),
    )
  end
  let(:sealers) { { identity.service_provider => { 'facts' => ['agi'] } } }

  before do
    allow(IdentityConfig.store).to receive(:sealed_facts_enabled).and_return(enabled)
    allow(IdentityConfig.store).to receive(:sealed_facts_sealers).and_return(sealers)
    allow(IdentityConfig.store).to receive(:sealed_facts_signing_key)
      .and_return(OpenSSL::PKey::EC.generate('prime256v1').to_pem)
    OutOfBandSessionAccessor.new(identity.rails_session_id).put_empty_user_session(50)
    request.headers['HTTP_AUTHORIZATION'] = "Bearer #{access_token}"
  end

  describe '#create' do
    subject(:action) { post :create }

    it 'issues a challenge that reads back for this access token alone' do
      action
      body = JSON.parse(response.body, symbolize_names: true)

      expect(response).to be_ok
      expect(body[:expires_in]).to eq(300)
      expect(SealedFacts::Challenge.read(body[:challenge], access_token:)).to be_present
      expect(SealedFacts::Challenge.read(body[:challenge], access_token: 'another')).to be_nil
    end

    context 'without an access token' do
      before { request.headers['HTTP_AUTHORIZATION'] = nil }

      it 'refuses' do
        action

        expect(response).to be_unauthorized
        expect(JSON.parse(response.body)).to eq('error' => 'invalid_token')
      end
    end

    context 'when the service provider is not listed' do
      let(:sealers) { {} }

      it 'refuses' do
        action

        expect(response).to be_forbidden
        expect(JSON.parse(response.body)).to eq('error' => 'fact_not_allowed')
      end
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'responds not found' do
        action

        expect(response).to be_not_found
      end
    end
  end
end
