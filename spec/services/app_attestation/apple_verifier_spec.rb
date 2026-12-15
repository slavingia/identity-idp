require 'rails_helper'

RSpec.describe AppAttestation::AppleVerifier do
  include AppAttestationHelper

  subject(:verifier) do
    described_class.new(
      app_ids: [app_id],
      allow_development:,
      root_certificates: [attestation_root.last],
    )
  end

  let(:app_id) { 'ABCDE12345.gov.login.app' }
  let(:allow_development) { false }
  let(:key) { OpenSSL::PKey::EC.generate('prime256v1') }
  let(:key_id) { apple_key_id(key) }
  let(:client_data) { '{"challenge":"abc","method":"POST","path":"/"}' }

  describe '#verify_attestation' do
    let(:attestation) { apple_attestation(key:, app_id:, client_data:) }

    it 'returns the attested key' do
      attested = verifier.verify_attestation(attestation:, key_id:, client_data:)

      expect(attested.platform).to eq('ios')
      expect(attested.app_id).to eq(app_id)
      expect(attested.public_key).to eq(key.public_to_der)
    end

    it 'refuses a chain that does not end at a trusted root' do
      other_root = issue_attestation_certificate(
        subject: 'Other Root',
        key: OpenSSL::PKey::EC.generate('prime256v1'),
        ca: true,
      )
      verifier = described_class.new(
        app_ids: [app_id],
        allow_development:,
        root_certificates: [other_root],
      )

      expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
        .to raise_error(AppAttestation::Error, 'certificate_chain')
    end

    it 'refuses an attestation made for different client data' do
      expect { verifier.verify_attestation(attestation:, key_id:, client_data: 'other') }
        .to raise_error(AppAttestation::Error, 'nonce')
    end

    it 'refuses a key identifier that is not the attested key' do
      other_key_id = apple_key_id(OpenSSL::PKey::EC.generate('prime256v1'))

      expect { verifier.verify_attestation(attestation:, key_id: other_key_id, client_data:) }
        .to raise_error(AppAttestation::Error, 'key_id')
    end

    it 'refuses an app that is not configured' do
      attestation = apple_attestation(key:, app_id: 'ABCDE12345.com.example.other', client_data:)

      expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
        .to raise_error(AppAttestation::Error, 'app_id')
    end

    it 'refuses a key that has already been used' do
      attestation = apple_attestation(key:, app_id:, client_data:, counter: 1)

      expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
        .to raise_error(AppAttestation::Error, 'counter')
    end

    it 'refuses something that is not an attestation' do
      expect { verifier.verify_attestation(attestation: 'AAAA', key_id:, client_data:) }
        .to raise_error(AppAttestation::Error, 'malformed')
    end

    context 'with a development build' do
      let(:attestation) do
        apple_attestation(
          key:,
          app_id:,
          client_data:,
          aaguid: described_class::DEVELOPMENT_AAGUID,
        )
      end

      it 'refuses it' do
        expect { verifier.verify_attestation(attestation:, key_id:, client_data:) }
          .to raise_error(AppAttestation::Error, 'environment')
      end

      context 'when development builds are allowed' do
        let(:allow_development) { true }

        it 'returns the attested key' do
          expect(verifier.verify_attestation(attestation:, key_id:, client_data:).key_id)
            .to eq(key_id)
        end
      end
    end
  end

  describe '#verify_assertion' do
    let(:public_key) { key.public_to_der }
    let(:assertion) { apple_assertion(key:, app_id:, client_data:, counter: 5) }

    it 'returns the new counter' do
      counter = verifier.verify_assertion(
        assertion:, client_data:, public_key:, app_id:, stored_counter: 4,
      )

      expect(counter).to eq(5)
    end

    it 'refuses a counter that did not increase' do
      expect do
        verifier.verify_assertion(
          assertion:, client_data:, public_key:, app_id:, stored_counter: 5,
        )
      end.to raise_error(AppAttestation::Error, 'counter')
    end

    it 'refuses a signature over different client data' do
      expect do
        verifier.verify_assertion(
          assertion:, client_data: 'other', public_key:, app_id:, stored_counter: 0,
        )
      end.to raise_error(AppAttestation::Error, 'signature')
    end

    it 'refuses a signature from another key' do
      other_key = OpenSSL::PKey::EC.generate('prime256v1').public_to_der

      expect do
        verifier.verify_assertion(
          assertion:, client_data:, public_key: other_key, app_id:, stored_counter: 0,
        )
      end.to raise_error(AppAttestation::Error, 'signature')
    end

    it 'refuses an assertion for another app' do
      expect do
        verifier.verify_assertion(
          assertion:, client_data:, public_key:, app_id: 'OTHER.app', stored_counter: 0,
        )
      end.to raise_error(AppAttestation::Error, 'app_id')
    end
  end

  describe '.root_certificates' do
    it 'is the Apple App Attestation root' do
      certificate = described_class.root_certificates.first

      expect(certificate.subject.to_s).to include('CN=Apple App Attestation Root CA')
      expect(OpenSSL::Digest::SHA256.hexdigest(certificate.to_der)).to eq(
        '1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932',
      )
    end
  end
end
