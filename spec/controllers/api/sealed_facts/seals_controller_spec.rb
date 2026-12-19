require 'rails_helper'

RSpec.describe Api::SealedFacts::SealsController do
  include AppAttestationHelper

  let(:enabled) { true }
  let(:require_attestation) { false }
  let(:private_key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:access_token) { SecureRandom.hex }
  let(:user) { create(:user) }
  let(:ial) { Idp::Constants::IAL2 }
  let(:identity) do
    create(
      :service_provider_identity,
      rails_session_id: SecureRandom.hex,
      access_token:,
      user:,
      ial:,
    )
  end
  let(:app_id) { 'ABCDE12345.gov.example.taxapp' }
  let(:sealers) do
    {
      identity.service_provider => {
        'facts' => ['agi'],
        'ios_app_ids' => [app_id],
        'android_apps' => [],
      },
    }
  end
  let(:seals) { Array.new(8) { seal } }
  let(:seal_request) { { fact: 'agi', year: 2025, status: 'joint', seals: } }
  let(:body) { seal_request.to_json }

  def seal
    point = OpenSSL::PKey::EC.generate('prime256v1').public_key
    Base64.urlsafe_encode64(point.to_octet_string(:compressed), padding: false)
  end

  def json
    JSON.parse(response.body, symbolize_names: true)
  end

  before do
    stub_analytics
    allow(IdentityConfig.store).to receive(:sealed_facts_enabled).and_return(enabled)
    allow(IdentityConfig.store).to receive(:sealed_facts_sealers).and_return(sealers)
    allow(IdentityConfig.store).to receive(:sealed_facts_signing_key)
      .and_return(private_key.to_pem)
    allow(IdentityConfig.store).to receive(:sealed_facts_require_app_attestation)
      .and_return(require_attestation)
    create(:profile, :active, user:, verified_at: 1.hour.ago)
    OutOfBandSessionAccessor.new(identity.rails_session_id).put_empty_user_session(50)
    request.headers['HTTP_AUTHORIZATION'] = "Bearer #{access_token}"
    request.headers['CONTENT_TYPE'] = 'application/json'
  end

  describe '#create' do
    subject(:action) { post :create, body: }

    it 'signs each seal and says when they expire' do
      travel_to(Time.zone.parse('2026-12-18 15:04:05 UTC')) do
        action
        day = Time.zone.parse('2026-12-18 00:00:00 UTC').to_i

        expect(response).to be_ok
        expect(json[:expires_at]).to eq(day + 30.days.to_i)
        expect(json[:tokens].size).to eq(8)
        claims = json[:tokens].map do |token|
          JSON.parse(Base64.urlsafe_decode64(token.split('.')[1]))
        end
        expect(claims.map { |c| c['seal'] }).to eq(seals)
        expect(claims.first).to include(
          'iss' => Rails.application.routes.url_helpers.root_url,
          'fact' => 'agi',
          'year' => 2025,
          'status' => 'joint',
          'iat' => day,
        )
      end
    end

    it 'logs that seals were signed, and neither the seals nor who asked' do
      action

      expect(@analytics).to have_logged_event(
        :sealed_facts_seals_signed,
        success: true,
        client_id: identity.service_provider,
        fact: 'agi',
        year: 2025,
        count: 8,
      )
      logged = @analytics.events.to_json
      expect(logged).not_to include(seals.first)
      expect(logged).not_to include(user.uuid)
    end

    context 'when the request carries anything more than it should' do
      let(:seal_request) { { fact: 'agi', year: 2025, status: 'joint', seals:, amount: 45_050 } }

      it 'refuses, so an app that sent the figure by mistake finds out at once' do
        action

        expect(response).to have_http_status(:unprocessable_entity)
        expect(json).to eq(error: 'seal_invalid')
        expect(@analytics.events.to_json).not_to include('45050')
      end
    end

    context 'when the body is not what was asked for' do
      [
        ['is not JSON', 'fact=agi'],
        ['is a list', '[]'],
        ['has a seal that is not a point', { fact: 'agi', year: 2025, status: 'joint',
                                             seals: ['A' * 44] }.to_json],
        ['names a year as text', { fact: 'agi', year: '2025', status: 'joint',
                                   seals: ['A' * 44] }.to_json],
      ].each do |name, sent|
        context "because it #{name}" do
          let(:body) { sent }

          it 'refuses' do
            action

            expect(response).to have_http_status(:unprocessable_entity)
            expect(json).to eq(error: 'seal_invalid')
          end
        end
      end
    end

    context 'when the app is listed for another fact' do
      let(:seal_request) { { fact: 'wages', year: 2025, status: 'joint', seals: } }

      it 'refuses' do
        action

        expect(response).to be_forbidden
        expect(json).to eq(error: 'fact_not_allowed')
      end
    end

    context 'when the app asks for a fact that is real but belongs to another agency' do
      let(:seal_request) { { fact: 'va_rating', year: 2026, status: 'current', seals: } }

      it 'refuses' do
        action

        expect(response).to be_forbidden
        expect(json).to eq(error: 'fact_not_allowed')
      end
    end

    context 'when the service provider is not listed' do
      let(:sealers) { {} }

      it 'refuses' do
        action

        expect(response).to be_forbidden
        expect(json).to eq(error: 'fact_not_allowed')
      end
    end

    context 'without an access token' do
      before { request.headers['HTTP_AUTHORIZATION'] = nil }

      it 'refuses' do
        action

        expect(response).to be_unauthorized
        expect(json).to eq(error: 'invalid_token')
      end
    end

    context 'when the session was not started as a verified one' do
      let(:ial) { Idp::Constants::IAL1 }

      it 'refuses' do
        action

        expect(response).to be_forbidden
        expect(json).to eq(error: 'identity_not_verified')
        expect(@analytics).to have_logged_event(
          :sealed_facts_seals_signed,
          success: false,
          error: :identity_not_verified,
        )
      end
    end

    context 'when the person no longer has a verified profile' do
      before { user.profiles.each { |profile| profile.update!(active: false) } }

      it 'refuses' do
        action

        expect(response).to be_forbidden
        expect(json).to eq(error: 'identity_not_verified')
      end
    end

    context 'when the person has asked as often as a day allows' do
      before do
        RateLimiter.new(rate_limit_type: :sealed_facts, user:).increment_to_limited!
      end

      it 'refuses and says when to come back' do
        action

        expect(response).to have_http_status(:too_many_requests)
        expect(json).to eq(error: 'rate_limited')
        expect(response.headers['Retry-After'].to_i).to be_positive
      end
    end

    context 'when the app must be attested' do
      let(:require_attestation) { true }
      let(:device_key) { OpenSSL::PKey::EC.generate('prime256v1') }
      let(:attested_app_id) { app_id }
      let(:challenge) { SealedFacts::Challenge.issue(access_token:) }
      let(:client_data) do
        {
          challenge:,
          method: 'POST',
          path: '/api/sealed_facts/seals',
          body_sha256: OpenSSL::Digest::SHA256.hexdigest(body),
          iat: Time.zone.now.to_i,
        }.to_json
      end
      let(:header) do
        payload = {
          platform: 'ios',
          key_id: apple_key_id(device_key),
          client_data: Base64.urlsafe_encode64(client_data, padding: false),
          assertion: apple_assertion(
            key: device_key, app_id: attested_app_id, client_data:, counter: 1
          ),
          attestation: apple_attestation(key: device_key, app_id: attested_app_id, client_data:),
        }
        "v1.#{Base64.urlsafe_encode64(payload.to_json, padding: false)}"
      end

      before do
        allow(AppAttestation::AppleVerifier).to receive(:root_certificates)
          .and_return([attestation_root.last])
        allow(IdentityConfig.store).to receive(:native_app_attestation_allow_development)
          .and_return(false)
        request.headers['X-Login-App-Attestation'] = header
      end

      it 'signs for an attested copy of the sealer’s own app' do
        action

        expect(response).to be_ok
        expect(response.headers['X-Login-App-Attestation-Result']).to eq('verified')
        expect(json[:tokens].size).to eq(8)
        expect(AppAttestationKey.find_by(platform: 'ios').app_id).to eq(app_id)
      end

      context 'without the header' do
        let(:header) { nil }

        it 'refuses' do
          action

          expect(response).to be_forbidden
          expect(json).to eq(error: 'app_not_attested')
        end
      end

      context 'when another app made the request' do
        let(:attested_app_id) { 'ABCDE12345.gov.example.other' }

        it 'refuses, and keeps no key for it' do
          action

          expect(response).to be_forbidden
          expect(json).to eq(error: 'app_not_attested')
          expect(AppAttestationKey.count).to eq(0)
        end
      end

      context 'when the challenge was issued to another access token' do
        let(:challenge) { SealedFacts::Challenge.issue(access_token: SecureRandom.hex) }

        it 'refuses' do
          action

          expect(response).to be_forbidden
          expect(response.headers['X-Login-App-Attestation-Result']).to eq('rejected')
        end
      end

      context 'when the body is not the one the app attested' do
        subject(:action) do
          post :create, body: { fact: 'agi', year: 2025, status: 'joint', seals: [seal] }.to_json
        end

        it 'refuses' do
          action

          expect(response).to be_forbidden
          expect(json).to eq(error: 'app_not_attested')
        end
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
