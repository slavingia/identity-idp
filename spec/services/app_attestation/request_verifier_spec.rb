require 'rails_helper'

RSpec.describe AppAttestation::RequestVerifier do
  include AppAttestationHelper

  subject(:result) do
    described_class.new(header:, challenge:, method:, path:, body:).call
  end

  let(:app_id) { 'ABCDE12345.gov.login.app' }
  let(:package_name) { 'gov.login.app' }
  let(:key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:method) { 'POST' }
  let(:path) { '/sign_up/enter_email' }
  let(:body) { 'user%5Bemail%5D=test%40example.com' }
  let(:challenge_value) { SecureRandom.urlsafe_base64(32) }
  let(:challenge) { { 'value' => challenge_value, 'issued_at' => Time.zone.now.to_i } }
  let(:claims) do
    {
      challenge: challenge_value,
      method:,
      path:,
      body_sha256: OpenSSL::Digest::SHA256.hexdigest(body),
      iat: Time.zone.now.to_i,
    }
  end
  let(:client_data) { claims.to_json }
  let(:platform) { 'ios' }
  let(:key_id) { apple_key_id(key) }
  let(:attestation) { apple_attestation(key:, app_id:, client_data:) }
  let(:assertion) { apple_assertion(key:, app_id:, client_data:, counter: 1) }
  let(:payload) do
    {
      platform:,
      key_id:,
      client_data: Base64.urlsafe_encode64(client_data, padding: false),
      assertion:,
      attestation:,
    }
  end
  let(:header) { "v1.#{Base64.urlsafe_encode64(payload.to_json, padding: false)}" }

  before do
    allow(IdentityConfig.store).to receive(:native_app_ios_app_ids).and_return([app_id])
    allow(IdentityConfig.store).to receive(:native_app_android_apps).and_return(
      [{ 'package_name' => package_name, 'sha256_cert_fingerprints' => [(['AB'] * 32).join(':')] }],
    )
    allow(IdentityConfig.store).to receive(:native_app_attestation_android_root_certificates)
      .and_return([attestation_root.last.to_pem])
    allow(AppAttestation::AppleVerifier).to receive(:root_certificates)
      .and_return([attestation_root.last])
  end

  context 'when the request may come from named apps only' do
    subject(:result) do
      described_class.new(header:, challenge:, method:, path:, body:, apps:).call
    end

    let(:apps) { { 'ios_app_ids' => [app_id], 'android_apps' => [] } }

    it 'verifies a key one of those apps holds' do
      expect(result.to_h).to eq(success: true, platform: 'ios', enrolled: true, error: nil)
    end

    context 'when the app is configured but is not one of them' do
      let(:apps) { { 'ios_app_ids' => ['ABCDE12345.gov.example.other'], 'android_apps' => [] } }

      it 'refuses to enroll the key' do
        expect(result.to_h).to include(success: false, error: :app_id)
        expect(AppAttestationKey.count).to eq(0)
      end

      it 'refuses a key the app enrolled before, and leaves its counter alone' do
        described_class.new(header:, challenge:, method:, path:, body:).call
        stored = AppAttestationKey.find_by(platform: 'ios', key_id:)

        expect(result.to_h).to include(success: false, error: :app_id)
        expect(stored.reload.sign_count).to eq(1)
      end
    end
  end

  context 'without a header' do
    let(:header) { nil }

    it 'is unverified' do
      expect(result.status).to eq(:unverified)
      expect(result.verified?).to eq(false)
    end
  end

  context 'with an iOS key seen for the first time' do
    it 'verifies the request and stores the key' do
      expect(result.to_h).to eq(success: true, platform: 'ios', enrolled: true, error: nil)

      stored = AppAttestationKey.find_by(platform: 'ios', key_id:)
      expect(stored.app_id).to eq(app_id)
      expect(stored.sign_count).to eq(1)
      expect(stored.public_key_der).to eq(key.public_to_der)
    end
  end

  context 'with an iOS key that is already stored' do
    let(:attestation) { nil }
    let(:stored_sign_count) { 0 }

    before do
      AppAttestationKey.create!(
        platform: 'ios',
        key_id:,
        public_key: Base64.strict_encode64(key.public_to_der),
        app_id:,
        sign_count: stored_sign_count,
      )
    end

    it 'verifies the request without an attestation' do
      expect(result.to_h).to eq(success: true, platform: 'ios', enrolled: false, error: nil)
      expect(AppAttestationKey.find_by(key_id:).sign_count).to eq(1)
    end

    context 'when the assertion is replayed' do
      let(:stored_sign_count) { 1 }

      it 'is rejected' do
        expect(result.to_h).to include(success: false, error: :counter)
      end
    end
  end

  context 'with an Android key seen for the first time' do
    let(:platform) { 'android' }
    let(:key_id) { android_key_id(key) }
    let(:attestation) do
      android_attestation(key:, package_name:, signing_digest: 'ab' * 32, client_data:)
    end
    let(:assertion) { android_assertion(key:, client_data:) }

    it 'verifies the request and stores the key' do
      expect(result.to_h).to eq(success: true, platform: 'android', enrolled: true, error: nil)
      expect(AppAttestationKey.find_by(platform: 'android', key_id:).app_id).to eq(package_name)
    end
  end

  context 'with a key that is not stored and no attestation' do
    let(:attestation) { nil }

    it 'is rejected' do
      expect(result.to_h).to include(success: false, error: :attestation_missing)
    end
  end

  context 'when the challenge is not the one issued to the session' do
    let(:challenge) { { 'value' => 'another', 'issued_at' => Time.zone.now.to_i } }

    it 'is rejected' do
      expect(result.to_h).to include(success: false, error: :challenge)
    end
  end

  context 'when the session has no challenge' do
    let(:challenge) { nil }

    it 'is rejected' do
      expect(result.to_h).to include(success: false, error: :challenge)
    end
  end

  context 'when the challenge has expired' do
    let(:challenge) { { 'value' => challenge_value, 'issued_at' => 6.minutes.ago.to_i } }

    it 'is rejected' do
      expect(result.to_h).to include(success: false, error: :challenge)
    end
  end

  context 'when the header was made for another path' do
    let(:claims) { super().merge(path: '/') }

    it 'is rejected' do
      expect(result.to_h).to include(success: false, error: :request)
    end
  end

  context 'when the header was made for another body' do
    let(:claims) { super().merge(body_sha256: OpenSSL::Digest::SHA256.hexdigest('other')) }

    it 'is rejected' do
      expect(result.to_h).to include(success: false, error: :request)
    end
  end

  context 'when the header is not in the expected form' do
    let(:header) { 'v2.abc' }

    it 'is rejected' do
      expect(result.to_h).to include(success: false, error: :malformed)
    end
  end

  context 'when the platform is unknown' do
    let(:platform) { 'other' }

    it 'is rejected' do
      expect(result.to_h).to include(success: false, error: :platform)
    end
  end
end
