require 'rails_helper'

RSpec.describe AppAttestation::AndroidVerifier do
  include AppAttestationHelper

  subject(:verifier) do
    described_class.new(apps:, root_certificates: [attestation_root.last])
  end

  let(:package_name) { 'gov.login.app' }
  let(:signing_digest) { 'ab' * 32 }
  let(:apps) do
    [{ 'package_name' => package_name, 'sha256_cert_fingerprints' => [(['AB'] * 32).join(':')] }]
  end
  let(:key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:key_id) { android_key_id(key) }
  let(:client_data) { '{"challenge":"abc","method":"POST","path":"/"}' }
  let(:attestation_options) { {} }
  let(:attestation) do
    android_attestation(key:, package_name:, signing_digest:, client_data:, **attestation_options)
  end

  describe '#verify_attestation' do
    it 'returns the attested key' do
      attested = verifier.verify_attestation(attestation:, key_id:, client_data:)

      expect(attested.platform).to eq('android')
      expect(attested.app_id).to eq(package_name)
      expect(attested.public_key).to eq(key.public_to_der)
    end

    it 'refuses a chain that does not end at a trusted root' do
      verifier = described_class.new(apps:)

      expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
        .to raise_error(AppAttestation::Error, 'certificate_chain')
    end

    it 'refuses a key made for a different challenge' do
      expect { verifier.verify_attestation(attestation:, key_id:, client_data: 'other') }
        .to raise_error(AppAttestation::Error, 'nonce')
    end

    it 'refuses a key identifier that is not the attested key' do
      other_key_id = android_key_id(OpenSSL::PKey::EC.generate('prime256v1'))

      expect { verifier.verify_attestation(attestation:, key_id: other_key_id, client_data:) }
        .to raise_error(AppAttestation::Error, 'key_id')
    end

    context 'with a key held in software' do
      let(:attestation_options) { { security_level: 0 } }

      it 'refuses it' do
        expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
          .to raise_error(AppAttestation::Error, 'security_level')
      end
    end

    context 'with an unlocked bootloader' do
      let(:attestation_options) { { device_locked: false } }

      it 'refuses it' do
        expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
          .to raise_error(AppAttestation::Error, 'root_of_trust')
      end
    end

    context 'with a boot state that is not verified' do
      let(:attestation_options) { { verified_boot_state: 2 } }

      it 'refuses it' do
        expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
          .to raise_error(AppAttestation::Error, 'root_of_trust')
      end
    end

    context 'with another package' do
      let(:attestation) do
        android_attestation(key:, package_name: 'com.example.other', signing_digest:, client_data:)
      end

      it 'refuses it' do
        expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
          .to raise_error(AppAttestation::Error, 'app_id')
      end
    end

    context 'with the right package signed by someone else' do
      let(:signing_digest) { 'cd' * 32 }

      it 'refuses it' do
        expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
          .to raise_error(AppAttestation::Error, 'app_id')
      end
    end
  end

  describe '#verify_assertion' do
    let(:public_key) { key.public_to_der }
    let(:assertion) { android_assertion(key:, client_data:) }

    it 'accepts a signature by the attested key' do
      expect { verifier.verify_assertion(assertion:, client_data:, public_key:) }
        .not_to raise_error
    end

    it 'refuses a signature over different client data' do
      expect { verifier.verify_assertion(assertion:, client_data: 'other', public_key:) }
        .to raise_error(AppAttestation::Error, 'signature')
    end
  end
end
