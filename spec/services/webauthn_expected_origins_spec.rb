require 'rails_helper'
require 'webauthn/fake_client'

RSpec.describe WebauthnExpectedOrigins do
  subject(:expected_origins) { described_class.new(web_origin) }

  let(:web_origin) { 'http://localhost:3000' }
  let(:enabled) { true }
  let(:challenge) { SecureRandom.random_bytes(32) }
  let(:encoded_challenge) { Base64.urlsafe_encode64(challenge, padding: false) }
  let(:android_origin) { 'android:apk-key-hash:FG3pg8VzBlDY7rmVLzT8ZBagg0LmHb6oigSWsj_PROU' }
  let(:android_apps) do
    [
      {
        'package_name' => 'gov.login.app',
        'sha256_cert_fingerprints' => [
          '14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:' \
            '16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5',
        ],
      },
    ]
  end

  before do
    allow(IdentityConfig.store).to receive(:webauthn_native_app_origins_enabled)
      .and_return(enabled)
    allow(IdentityConfig.store).to receive(:native_app_android_apps).and_return(android_apps)
  end

  context 'when disabled' do
    let(:enabled) { false }

    it 'expects only the web origin and leaves the relying party id to be derived from it' do
      expect(expected_origins.origins).to eq([web_origin])
      expect(expected_origins.verification_options).to eq({})
    end
  end

  context 'when enabled' do
    it 'adds the configured Android origins and pins the relying party id to the web host' do
      expect(expected_origins.origins).to eq([web_origin, android_origin])
      expect(expected_origins.verification_options).to eq(rp_id: 'localhost')
    end

    it 'accepts a credential created and used by the configured Android app' do
      client = WebAuthn::FakeClient.new(android_origin)
      created = client.create(challenge: encoded_challenge, rp_id: 'localhost')
      attestation_response = WebAuthn::AuthenticatorAttestationResponse.new(
        attestation_object: Base64.urlsafe_decode64(created['response']['attestationObject']),
        client_data_json: Base64.urlsafe_decode64(created['response']['clientDataJSON']),
      )

      expect(
        attestation_response.valid?(
          challenge,
          expected_origins.origins,
          **expected_origins.verification_options,
        ),
      ).to eq(true)

      asserted = client.get(challenge: encoded_challenge, rp_id: 'localhost')
      assertion_response = WebAuthn::AuthenticatorAssertionResponse.new(
        authenticator_data: Base64.urlsafe_decode64(asserted['response']['authenticatorData']),
        client_data_json: Base64.urlsafe_decode64(asserted['response']['clientDataJSON']),
        signature: Base64.urlsafe_decode64(asserted['response']['signature']),
      )

      expect(
        assertion_response.valid?(
          challenge,
          expected_origins.origins,
          public_key: attestation_response.credential.public_key,
          sign_count: 0,
          **expected_origins.verification_options,
        ),
      ).to eq(true)
    end

    it 'refuses a credential from an app that is not configured' do
      client = WebAuthn::FakeClient.new('android:apk-key-hash:somebody-else')
      created = client.create(challenge: encoded_challenge, rp_id: 'localhost')
      attestation_response = WebAuthn::AuthenticatorAttestationResponse.new(
        attestation_object: Base64.urlsafe_decode64(created['response']['attestationObject']),
        client_data_json: Base64.urlsafe_decode64(created['response']['clientDataJSON']),
      )

      expect(
        attestation_response.valid?(
          challenge,
          expected_origins.origins,
          **expected_origins.verification_options,
        ),
      ).to eq(false)
    end
  end
end
