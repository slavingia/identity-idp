require 'rails_helper'

RSpec.describe Api::Internal::AppAttestationController do
  let(:enabled) { true }

  before do
    allow(IdentityConfig.store).to receive(:native_app_attestation_enabled).and_return(enabled)
  end

  describe '#challenge' do
    subject(:response) { get :challenge }

    it 'issues a challenge, keeps it in the session and includes a csrf token' do
      freeze_time do
        body = JSON.parse(response.body, symbolize_names: true)

        expect(body[:expires_in]).to eq(300)
        expect(Base64.urlsafe_decode64(body[:challenge]).bytesize).to eq(32)
        expect(session[:app_attestation_challenge]).to eq(
          'value' => body[:challenge],
          'issued_at' => Time.zone.now.to_i,
        )
        expect(response.headers['X-CSRF-Token']).to be_kind_of(String)
      end
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'responds not found' do
        expect(response).to be_not_found
      end
    end
  end
end
