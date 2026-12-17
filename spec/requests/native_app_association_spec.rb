require 'rails_helper'

RSpec.describe 'native app association files' do
  let(:enabled) { true }
  let(:ios_app_ids) { ['ABCDE12345.gov.login.app'] }
  let(:android_apps) do
    [{ 'package_name' => 'gov.login.app', 'sha256_cert_fingerprints' => ['AA:BB'] }]
  end

  before do
    allow(IdentityConfig.store).to receive(:native_app_association_enabled).and_return(enabled)
    allow(IdentityConfig.store).to receive(:native_app_ios_app_ids).and_return(ios_app_ids)
    allow(IdentityConfig.store).to receive(:native_app_android_apps).and_return(android_apps)
  end

  describe 'GET /.well-known/apple-app-site-association' do
    it 'responds with JSON and no session cookie' do
      get '/.well-known/apple-app-site-association'

      expect(response).to have_http_status(:ok)
      expect(response.media_type).to eq('application/json')
      expect(response.parsed_body['webcredentials']).to eq('apps' => ios_app_ids)
      expect(response.headers['Set-Cookie'].to_s).not_to include(APPLICATION_SESSION_COOKIE_KEY)
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'responds not found' do
        get '/.well-known/apple-app-site-association'

        expect(response).to have_http_status(:not_found)
      end
    end
  end

  describe 'GET /.well-known/assetlinks.json' do
    it 'responds with JSON' do
      get '/.well-known/assetlinks.json'

      expect(response).to have_http_status(:ok)
      expect(response.media_type).to eq('application/json')
      expect(response.parsed_body.first['target']['package_name']).to eq('gov.login.app')
    end

    context 'when disabled' do
      let(:enabled) { false }

      it 'responds not found' do
        get '/.well-known/assetlinks.json'

        expect(response).to have_http_status(:not_found)
      end
    end
  end
end
