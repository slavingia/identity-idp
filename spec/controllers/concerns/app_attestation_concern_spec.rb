require 'rails_helper'

RSpec.describe AppAttestationConcern, type: :controller do
  controller ApplicationController do
    def create
      render plain: app_attested?.to_s
    end
  end

  let(:enabled) { true }
  let(:result) do
    AppAttestation::RequestVerifier::Result.new(status: :verified, platform: 'ios', enrolled: true)
  end
  let(:verifier) { instance_double(AppAttestation::RequestVerifier, call: result) }
  let(:challenge) { { 'value' => 'abc', 'issued_at' => Time.zone.now.to_i } }

  before do
    stub_analytics
    allow(IdentityConfig.store).to receive(:native_app_attestation_enabled).and_return(enabled)
    allow(AppAttestation::RequestVerifier).to receive(:new).and_return(verifier)
    session[:app_attestation_challenge] = challenge
  end

  context 'with the header' do
    before { request.headers['X-Login-App-Attestation'] = 'v1.abc' }

    it 'checks the header against this request and uses up the challenge' do
      post :create, params: { a: 'b' }

      expect(AppAttestation::RequestVerifier).to have_received(:new).with(
        header: 'v1.abc',
        challenge:,
        method: 'POST',
        path: '/anonymous',
        body: 'a=b',
      )
      expect(session[:app_attestation_challenge]).to be_nil
      expect(response.body).to eq('true')
      expect(response.headers['X-Login-App-Attestation-Result']).to eq('verified')
      expect(@analytics).to have_logged_event(
        :app_attestation_verified,
        success: true,
        platform: 'ios',
        enrolled: true,
        error: nil,
      )
    end

    context 'when the attestation is refused' do
      let(:result) do
        AppAttestation::RequestVerifier::Result.new(
          status: :rejected,
          platform: 'ios',
          error: :signature,
        )
      end

      it 'does not treat the request as attested' do
        post :create

        expect(response.body).to eq('false')
        expect(response.headers['X-Login-App-Attestation-Result']).to eq('rejected')
      end
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'ignores the header' do
        post :create

        expect(AppAttestation::RequestVerifier).not_to have_received(:new)
        expect(response.body).to eq('false')
        expect(response.headers['X-Login-App-Attestation-Result']).to be_nil
        expect(session[:app_attestation_challenge]).to eq(challenge)
      end
    end
  end

  context 'without the header' do
    it 'does nothing' do
      post :create

      expect(AppAttestation::RequestVerifier).not_to have_received(:new)
      expect(response.body).to eq('false')
      expect(response.headers['X-Login-App-Attestation-Result']).to be_nil
    end
  end
end
